//go:build linux && cgo

package shellcode_stager

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// unmaskedExecMappings returns anonymous executable mappings that are not the
// stager stub itself. While the agent sleeps, every such mapping must have lost
// PROT_EXEC (the provider rewrites it to RW before XORing).
func unmaskedExecMappings(pid int, stagerImage []byte) ([]procMap, error) {
	maps, err := readProcMaps(pid)
	if err != nil {
		return nil, err
	}
	var bad []procMap
	for _, m := range maps {
		if m.path != "" || !strings.Contains(m.perms, "x") {
			continue
		}
		page := make([]byte, len(stagerImage))
		if readProcMem(pid, m.start, page) == nil &&
			bytes.Equal(page, stagerImage) {
			continue // the resident mask stub
		}
		bad = append(bad, m)
	}
	return bad, nil
}

// TestCAgentSleepMask runs a locally embedded C agent through stager_linux,
// lets its first check-in fail so it enters the sleep mask, and inspects the
// stopped-looking process from the test: the agent ELF must be gone from
// memory while the mask runs, then restored and functional enough to check in.
func TestCAgentSleepMask(t *testing.T) {
	requireCAgentE2E(t)

	tmpDir, err := os.MkdirTemp("", "c_agent_mask_e2e_*")
	if err != nil {
		t.Fatalf("create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// Set up C2 config/certs but deliberately do not start the servers yet.
	httpPort := setupCAgentWorkspace(t, tmpDir)
	// Deliberately embed an agent whose config is NOT marked stager-run. The
	// stager-published mask must still be used.
	res := buildCAgentResult(t, tmpDir, "shellcode", false)
	agentArgv := buildLocalStager(t, tmpDir, res.OutputFile, "raw")
	stagerImage, err := os.ReadFile(agentArgv[len(agentArgv)-1])
	if err != nil {
		t.Fatalf("read stager image: %v", err)
	}
	if len(stagerImage) > 4096 {
		stagerImage = stagerImage[:4096]
	}

	var out bytes.Buffer
	cmd := exec.Command(agentArgv[0], agentArgv[1:]...)
	cmd.Env = append(os.Environ(), "HOME="+tmpDir)
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start stager: %v", err)
	}
	defer func() { _ = cmd.Process.Kill() }()
	doneChan := make(chan error, 1)
	go func() { doneChan <- cmd.Wait() }()

	pid := cmd.Process.Pid
	marker := []byte("unsupported command\n")

	// Wait until the agent's anonymous ELF copies are mapped and then all
	// disappear behind the first failed check-in's sleep mask. Malasada stage0
	// decompresses the SO into a temporary anonymous buffer and unmaps it once
	// the PT_LOAD segments are copied, so refresh and prune tracked bases on
	// every poll instead of latching a stale unmapped address.
	var tracker anonELFTracker
	masked := false
	readMem := func(addr uint64, buf []byte) error {
		return readProcMem(pid, addr, buf)
	}
	hasMarker := func() bool {
		has, _ := procMemContains(pid, marker, true)
		return has
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case werr := <-doneChan:
			t.Fatalf("stager exited before masking: %v\nOutput:\n%s", werr, out.String())
		default:
		}
		if maps, err := readProcMaps(pid); err == nil {
			if tracker.poll(maps, hasMarker, readMem) {
				masked = true
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !tracker.seenELF {
		t.Fatalf("agent ELF copies never appeared in the stager process.\nOutput:\n%s", out.String())
	}
	if !masked {
		maps, _ := readProcMaps(pid)
		badExec, _ := unmaskedExecMappings(pid, stagerImage)
		t.Fatalf("agent image was never masked.\ntracked=%#x elfs=%#x badExec=%+v\nanonMaps:\n%s\nOutput:\n%s",
			tracker.trackedBases(), findAnonymousELFs(pid), badExec, formatAnonMaps(maps), out.String())
	}

	// While masked, no agent plaintext string and no anonymous agent ELF may
	// remain. The stager mask stub itself lives in a different mapping.
	if has, err := procMemContains(pid, marker, true); err != nil {
		t.Fatalf("scan masked process: %v", err)
	} else if has {
		t.Fatalf("agent plaintext marker still present while masked")
	}
	if bases := findAnonymousELFs(pid); len(bases) > 0 {
		t.Fatalf("anonymous ELFs are still visible while masked: %#x", bases)
	}
	if bad, err := unmaskedExecMappings(pid, stagerImage); err != nil {
		t.Fatalf("inspect executable mappings: %v", err)
	} else if len(bad) > 0 {
		t.Fatalf("agent executable mappings still have PROT_EXEC while masked: %#x", bad)
	}
	wantCmdline := []byte(strings.Join(cmd.Args, "\x00") + "\x00")
	if got, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err != nil {
		t.Fatalf("read masked process cmdline: %v", err)
	} else if !bytes.Equal(got, wantCmdline) {
		t.Fatalf("masked process argv is corrupted: got %q, want %q", got, wantCmdline)
	}

	// Let the masked sleep finish. Start the C2 now: the next retry must see a
	// restored image and check in, which also proves the XOR was reversible.
	defer startCAgentC2(t, httpPort)()
	_ = waitForCAgentCheckin(t, doneChan, &out, 60*time.Second)

	// The agent may enter its next masked cycle quickly after check-in; wait
	// for the awake window instead of sampling once.
	restored := false
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if has, err := procMemContains(pid, marker, true); err == nil && has {
			restored = true
			break
		}
		select {
		case werr := <-doneChan:
			t.Fatalf("stager exited while waiting for restore: %v\nOutput:\n%s", werr, out.String())
		default:
			time.Sleep(10 * time.Millisecond)
		}
	}
	if !restored {
		t.Fatalf("agent plaintext marker did not return after the mask")
	}
	// The beacon's filesystem commands are BOFs; a raw post-mask command is
	// covered by the module tests, while this test asserts the image is usable.

	// After the command the agent closes its idle tunnel and must re-enter the
	// masked state for the rest of the beacon interval.
	reMasked := false
	deadline = time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case werr := <-doneChan:
			t.Fatalf("stager exited while waiting for re-mask: %v\nOutput:\n%s", werr, out.String())
		default:
		}
		if maps, err := readProcMaps(pid); err == nil {
			if len(findAnonymousELFsInMaps(maps, readMem)) == 0 {
				reMasked = true
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !reMasked {
		t.Fatalf("agent did not return to masked sleep after the command.\nOutput:\n%s", out.String())
	}
	if bad, err := unmaskedExecMappings(pid, stagerImage); err != nil {
		t.Fatalf("inspect executable mappings after re-mask: %v", err)
	} else if len(bad) > 0 {
		t.Fatalf("agent executable mappings still have PROT_EXEC after re-mask: %#x", bad)
	}
}

type procMap struct {
	start uint64
	end   uint64
	perms string
	path  string
}

// anonELFTracker tracks anonymous ELF header pages across polls until every
// surviving ELF mapping has been masked in place. Temporary loader mappings
// that are unmapped before sleep (such as stage0's decompressed ELF buffer)
// are pruned once they leave /proc/<pid>/maps so they never block detection.
type anonELFTracker struct {
	seenMarker bool
	seenELF    bool
	originals  map[uint64][]byte
}

func anonReadableContains(maps []procMap, addr, length uint64) bool {
	if length == 0 || addr > ^uint64(0)-length {
		return false
	}
	end := addr + length
	for _, m := range maps {
		if m.path != "" || !strings.HasPrefix(m.perms, "r") {
			continue
		}
		if m.start <= addr && end <= m.end {
			return true
		}
	}
	return false
}

func findAnonymousELFsInMaps(maps []procMap, readPage func(addr uint64, buf []byte) error) []uint64 {
	var bases []uint64
	for _, m := range maps {
		if m.path != "" || !strings.HasPrefix(m.perms, "r") || m.end-m.start < 4 {
			continue
		}
		var magic [4]byte
		if readPage(m.start, magic[:]) == nil &&
			magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F' {
			bases = append(bases, m.start)
		}
	}
	return bases
}

func (tr *anonELFTracker) poll(maps []procMap, hasMarker func() bool, readPage func(addr uint64, buf []byte) error) bool {
	if tr.originals == nil {
		tr.originals = make(map[uint64][]byte)
	}
	if !tr.seenMarker {
		if !hasMarker() {
			return false
		}
		tr.seenMarker = true
	}

	anonByStart := make(map[uint64]procMap)
	for _, m := range maps {
		if m.path != "" || !strings.HasPrefix(m.perms, "r") || m.end-m.start < 4 {
			continue
		}
		anonByStart[m.start] = m
	}
	elfBases := findAnonymousELFsInMaps(maps, readPage)

	// Drop bases whose mappings were unmapped (e.g. stage0's temporary depack
	// buffer). Using containment rather than exact start equality keeps a base
	// tracked even if mprotect(..., RW) merges its VMA with a preceding rw-p VMA.
	for b, original := range tr.originals {
		if !anonReadableContains(maps, b, uint64(len(original))) {
			delete(tr.originals, b)
		}
	}

	for _, b := range elfBases {
		if _, ok := tr.originals[b]; ok {
			continue
		}
		m := anonByStart[b]
		pageLen := uint64(4096)
		if m.end-m.start < pageLen {
			pageLen = m.end - m.start
		}
		page := make([]byte, pageLen)
		if readPage(b, page) == nil {
			tr.originals[b] = page
			tr.seenELF = true
		}
	}

	if len(elfBases) > 0 || len(tr.originals) == 0 {
		return false
	}
	for b, original := range tr.originals {
		cur := make([]byte, len(original))
		if err := readPage(b, cur); err != nil || bytes.Equal(cur, original) {
			return false
		}
	}
	return true
}

func (tr *anonELFTracker) trackedBases() []uint64 {
	bases := make([]uint64, 0, len(tr.originals))
	for b := range tr.originals {
		bases = append(bases, b)
	}
	slices.Sort(bases)
	return bases
}

func formatAnonMaps(maps []procMap) string {
	var b strings.Builder
	for _, m := range maps {
		if m.path != "" {
			continue
		}
		fmt.Fprintf(&b, "  %x-%x %s\n", m.start, m.end, m.perms)
	}
	return b.String()
}

func readProcMaps(pid int) ([]procMap, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, err
	}
	var maps []procMap
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		parts := strings.SplitN(fields[0], "-", 2)
		if len(parts) != 2 {
			continue
		}
		start, err1 := strconv.ParseUint(parts[0], 16, 64)
		end, err2 := strconv.ParseUint(parts[1], 16, 64)
		if err1 != nil || err2 != nil || end <= start {
			continue
		}
		path := ""
		if len(fields) > 5 {
			path = strings.Join(fields[5:], " ")
		}
		maps = append(maps, procMap{start: start, end: end, perms: fields[1], path: path})
	}
	return maps, nil
}

func readProcMem(pid int, addr uint64, buf []byte) error {
	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.ReadAt(buf, int64(addr))
	return err
}

func findAnonymousELFs(pid int) []uint64 {
	maps, err := readProcMaps(pid)
	if err != nil {
		return nil
	}
	return findAnonymousELFsInMaps(maps, func(addr uint64, buf []byte) error {
		return readProcMem(pid, addr, buf)
	})
}

func procMemContains(pid int, needle []byte, anonymousOnly bool) (bool, error) {
	maps, err := readProcMaps(pid)
	if err != nil {
		return false, err
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		return false, err
	}
	defer f.Close()

	const chunk = 1 << 20
	overlap := len(needle) - 1
	if overlap < 0 {
		overlap = 0
	}
	buf := make([]byte, chunk)
	for _, m := range maps {
		if !strings.HasPrefix(m.perms, "r") || (anonymousOnly && m.path != "") {
			continue
		}
		for off := m.start; off < m.end; {
			n := uint64(chunk)
			if m.end-off < n {
				n = m.end - off
			}
			if _, err := f.ReadAt(buf[:n], int64(off)); err != nil {
				break // unreadable tail/gap; move to the next mapping
			}
			if bytes.Contains(buf[:n], needle) {
				return true, nil
			}
			if n <= uint64(overlap) {
				break
			}
			off += n - uint64(overlap)
		}
	}
	return false, nil
}
