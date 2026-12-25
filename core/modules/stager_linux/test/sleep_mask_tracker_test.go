//go:build linux && cgo

package shellcode_stager

import (
	"errors"
	"testing"
)

func makeFakeELFPage(tag byte) []byte {
	page := make([]byte, 4096)
	copy(page, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, tag})
	return page
}

func xorCopy(src []byte, key byte) []byte {
	out := make([]byte, len(src))
	for i, b := range src {
		out[i] = b ^ key
	}
	return out
}

func fakePageReader(pages map[uint64][]byte) func(uint64, []byte) error {
	return func(addr uint64, buf []byte) error {
		p, ok := pages[addr]
		if !ok || len(buf) > len(p) {
			return errors.New("EIO")
		}
		copy(buf, p[:len(buf)])
		return nil
	}
}

// TestAnonELFTrackerPrunesUnmappedTempBuffer reproduces the race where the test
// snapshots stage0's temporary decompressed ELF buffer before stage0 unmaps it.
func TestAnonELFTrackerPrunesUnmappedTempBuffer(t *testing.T) {
	const (
		depacked uint64 = 0x70000000
		exeBase  uint64 = 0x71000000
		interp   uint64 = 0x72000000
	)
	var tr anonELFTracker
	hasMarker := func() bool { return true }

	// Poll 1: stage0 has decompressed into depacked; exe is not mapped yet.
	pages1 := map[uint64][]byte{depacked: makeFakeELFPage(1)}
	maps1 := []procMap{{start: depacked, end: depacked + 0x10000, perms: "rw-p"}}
	if tr.poll(maps1, hasMarker, fakePageReader(pages1)) {
		t.Fatal("reported masked while depacked ELF is still visible")
	}
	if !tr.seenELF {
		t.Fatal("expected seenELF after observing depacked")
	}

	// Poll 2: stage0 mapped exe and ld-linux and unmapped depacked.
	exePage := makeFakeELFPage(2)
	interpPage := makeFakeELFPage(3)
	pages2 := map[uint64][]byte{exeBase: exePage, interp: interpPage}
	maps2 := []procMap{
		{start: exeBase, end: exeBase + 0x10000, perms: "r--p"},
		{start: interp, end: interp + 0x10000, perms: "r--p"},
	}
	if tr.poll(maps2, hasMarker, fakePageReader(pages2)) {
		t.Fatal("reported masked while exe and interp are still unmasked")
	}
	if got := tr.trackedBases(); len(got) != 2 || got[0] != exeBase || got[1] != interp {
		t.Fatalf("trackedBases = %#x, want [%#x %#x]", got, exeBase, interp)
	}

	// Poll 3: sleep mask XORed both exe and interp in place.
	pages3 := map[uint64][]byte{
		exeBase: xorCopy(exePage, 0x5a),
		interp:  xorCopy(interpPage, 0x5a),
	}
	maps3 := []procMap{
		{start: exeBase, end: exeBase + 0x10000, perms: "rw-p"},
		{start: interp, end: interp + 0x10000, perms: "rw-p"},
	}
	if !tr.poll(maps3, hasMarker, fakePageReader(pages3)) {
		t.Fatal("expected masked=true after depacked was pruned and surviving ELFs were XORed")
	}
}

// TestAnonELFTrackerSurvivesVMAMerge verifies that mprotect(..., RW) merging an
// ELF header VMA with a preceding anonymous rw-p VMA does not falsely prune the
// tracked base.
func TestAnonELFTrackerSurvivesVMAMerge(t *testing.T) {
	const (
		prevRW  uint64 = 0x70ff0000
		exeBase uint64 = 0x71000000
	)
	var tr anonELFTracker
	hasMarker := func() bool { return true }

	exePage := makeFakeELFPage(7)
	mapsBefore := []procMap{
		{start: prevRW, end: exeBase, perms: "rw-p"},
		{start: exeBase, end: exeBase + 0x10000, perms: "r--p"},
	}
	if tr.poll(mapsBefore, hasMarker, fakePageReader(map[uint64][]byte{exeBase: exePage})) {
		t.Fatal("reported masked before XOR")
	}

	// After mprotect(..., RW), the kernel merges [prevRW, exeBase) and
	// [exeBase, exeBase+0x10000) into one VMA starting at prevRW.
	mapsMerged := []procMap{
		{start: prevRW, end: exeBase + 0x10000, perms: "rw-p"},
	}
	pagesAfter := map[uint64][]byte{
		prevRW:  make([]byte, 4096),
		exeBase: xorCopy(exePage, 0xa5),
	}
	if !tr.poll(mapsMerged, hasMarker, fakePageReader(pagesAfter)) {
		t.Fatal("expected masked=true when masked ELF VMA merged with preceding rw-p VMA")
	}
}

// TestAnonELFTrackerWaitsForAllELFs ensures partial masking does not break out
// of the wait loop while another anonymous ELF is still plaintext.
func TestAnonELFTrackerWaitsForAllELFs(t *testing.T) {
	const (
		exeBase uint64 = 0x71000000
		interp  uint64 = 0x72000000
	)
	var tr anonELFTracker
	hasMarker := func() bool { return true }
	exePage := makeFakeELFPage(4)
	interpPage := makeFakeELFPage(5)
	maps := []procMap{
		{start: exeBase, end: exeBase + 0x10000, perms: "rw-p"},
		{start: interp, end: interp + 0x10000, perms: "rw-p"},
	}

	if tr.poll(maps, hasMarker, fakePageReader(map[uint64][]byte{exeBase: exePage, interp: interpPage})) {
		t.Fatal("reported masked while both ELFs are plaintext")
	}
	if tr.poll(maps, hasMarker, fakePageReader(map[uint64][]byte{exeBase: xorCopy(exePage, 0x33), interp: interpPage})) {
		t.Fatal("reported masked while interp ELF is still plaintext")
	}
	if !tr.poll(maps, hasMarker, fakePageReader(map[uint64][]byte{exeBase: xorCopy(exePage, 0x33), interp: xorCopy(interpPage, 0x33)})) {
		t.Fatal("expected masked=true once every anonymous ELF was XORed")
	}
}

// TestAnonELFTrackerRejectsUnmaskedOrEmpty checks that unchanged images and
// completely unmapped images never report masked=true.
func TestAnonELFTrackerRejectsUnmaskedOrEmpty(t *testing.T) {
	const exeBase uint64 = 0x71000000
	var tr anonELFTracker
	exePage := makeFakeELFPage(9)
	maps := []procMap{{start: exeBase, end: exeBase + 0x10000, perms: "r--p"}}

	if tr.poll(maps, func() bool { return false }, fakePageReader(map[uint64][]byte{exeBase: exePage})) {
		t.Fatal("reported masked before marker appeared")
	}
	if tr.seenELF {
		t.Fatal("should not record ELF bases before marker appears")
	}
	if tr.poll(maps, func() bool { return true }, fakePageReader(map[uint64][]byte{exeBase: exePage})) {
		t.Fatal("reported masked while ELF is unchanged")
	}
	// If every tracked ELF mapping is simply unmapped rather than XORed in place,
	// originals becomes empty and poll must return false.
	if tr.poll(nil, func() bool { return true }, fakePageReader(nil)) {
		t.Fatal("reported masked when no surviving ELF mapping remained")
	}
}
