// Copyright © 2016 Zlatko Čalušić
//
// Use of this source code is governed by an MIT-style license that can be found in the LICENSE file.

// adapted by jm33-m0, 2021

//go:build linux

package sysinfo

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strings"
)

const osReleaseFile = "/etc/os-release"

var (
	rePrettyName = regexp.MustCompile(`^PRETTY_NAME=(.*)$`)
	reID         = regexp.MustCompile(`^ID=(.*)$`)
	reVersionID  = regexp.MustCompile(`^VERSION_ID=(.*)$`)
	reUbuntu     = regexp.MustCompile(`[\( ]([\d\.]+)`)
	reCentOS     = regexp.MustCompile(`^CentOS( Linux)? release ([\d\.]+) `)
	reRedhat     = regexp.MustCompile(`[\( ]([\d\.]+)`)
)

func GetOSInfo() (osinfo *OSInfo) {
	osinfo = &OSInfo{}
	// This seems to be the best and most portable way to detect OS architecture (NOT kernel!).
	// Both glibc (ld-linux) and musl (ld-musl) loaders are recognised.
	for _, loader := range []struct {
		path string
		arch string
	}{
		{"/lib64/ld-linux-x86-64.so.2", "amd64"},
		{"/lib/ld-musl-x86_64.so.1", "amd64"},
		{"/lib/ld-linux.so.2", "i386"},
		{"/lib/ld-musl-i386.so.1", "i386"},
	} {
		if _, err := os.Stat(loader.path); err == nil {
			osinfo.Architecture = loader.arch
			break
		}
	}

	if _, err := os.Stat(osReleaseFile); os.IsNotExist(err) {
		// Legacy hosts may have no os-release. Read the vendor release file
		// directly; a beacon must not create or modify system files.
		if release := slurpFile("/etc/centos-release"); release != "" {
			osinfo.Vendor = "CentOS"
			osinfo.Name = release
		} else if release := slurpFile("/etc/redhat-release"); release != "" {
			osinfo.Vendor = "Red Hat"
			osinfo.Name = release
		}
		osinfo.Kernel = GetKernelVersion()
		return osinfo
	}

	f, err := os.Open(osReleaseFile)
	if err != nil {
		return osinfo
	}
	defer f.Close()

	osinfo.Vendor = "Linux"
	os_id := ""
	s := bufio.NewScanner(f)
	for s.Scan() {
		if m := rePrettyName.FindStringSubmatch(s.Text()); m != nil {
			osinfo.Name = strings.Trim(m[1], `"`)
		} else if m := reID.FindStringSubmatch(s.Text()); m != nil {
			os_id = strings.Trim(m[1], `"`)
		} else if m := reVersionID.FindStringSubmatch(s.Text()); m != nil {
			osinfo.Version = strings.Trim(m[1], `"`)
		}
	}

	// kernel
	osinfo.Kernel = GetKernelVersion()

	switch os_id {
	case "debian":
		osinfo.Release = slurpFile("/etc/debian_version")
		osinfo.Vendor = "Debian"
	case "ubuntu":
		if m := reUbuntu.FindStringSubmatch(osinfo.Name); m != nil {
			osinfo.Release = m[1]
		}
		osinfo.Vendor = "Canonical"
	case "centos":
		if release := slurpFile("/etc/centos-release"); release != "" {
			if m := reCentOS.FindStringSubmatch(release); m != nil {
				osinfo.Release = m[2]
			}
		}
		osinfo.Vendor = "Red Hat"
	case "rhel":
		if release := slurpFile("/etc/redhat-release"); release != "" {
			if m := reRedhat.FindStringSubmatch(release); m != nil {
				osinfo.Release = m[1]
			}
		}
		if len(osinfo.Release) == 0 {
			if m := reRedhat.FindStringSubmatch(osinfo.Name); m != nil {
				osinfo.Release = m[1]
			}
		}
		osinfo.Vendor = "Red Hat"

	case "fedora":
		osinfo.Vendor = "Red Hat"

	case "arch":
		osinfo.Vendor = "Arch"
		osinfo.Release = "rolling"

	case "kali":
		osinfo.Vendor = "Offensive Security"
		osinfo.Release = slurpFile("/etc/debian_version")

	}
	return osinfo
}

func GetKernelVersion() (uname string) {
	release, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		release = []byte("unknown_release")
	}
	version, err := os.ReadFile("/proc/sys/kernel/version")
	if err != nil {
		version = []byte("unknown_version")
	}

	return fmt.Sprintf("%s Linux %s", release, version)
}

// Read one-liner text files, strip newline.
func slurpFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}

	return strings.TrimSpace(string(data))
}
