package evidence

import "testing"

func TestValidateAcceptsAnnotatedCDBCrashOutput(t *testing.T) {
	recordedCmd := "@'\n.symfix\n.reload\nsxe -c \"kb; .ecxr; !analyze -v; .dump /ma C:\\LitterBox\\emp-debug\\dumps\\fc.dmp; q\" c000001d\ng\n'@ | Set-Content C:\\LitterBox\\emp-debug\\cmd.txt; & 'C:\\Program Files\\cdb.exe' -cf C:\\LitterBox\\emp-debug\\cmd.txt rundll32.exe C:\\LitterBox\\emp-debug\\r21c26.dll,Run"
	recordedOut := `
PROCESS_NAME: rundll32.exe
ERROR_CODE: (NTSTATUS) 0xc000001d - {EXCEPTION} Illegal Instruction
FAULTING_MODULE: r21c26.dll
000002bf` + "`" + `ad980002 07 ???
r21c26!run_payload+0x44
Creating C:LitterBoxemp-debugdumpsfc.dmp - mini user dump
Dump successfully written
`
	exchanges := []Exchange{{Command: recordedCmd, Output: recordedOut}}

	// Annotated stack frame, annotated dump path with cdb-stripped backslashes,
	// and clipped/wrapped multi-line command should all validate cleanly.
	diag := Diagnosis{
		SourceFixRequired: true,
		DebuggerEvidence: &Evidence{
			Kind:           KindCrash,
			Tool:           "cdb",
			Command:        "GuestSSH action=exec running:\n& 'C:\\Program Files\\cdb.exe' -cf C:\\LitterBox\\emp-debug\\cmd.txt rundll32.exe C:\\LitterBox\\emp-debug\\r21c26.dll,Run",
			DumpPath:       `C:\LitterBoxemp-debugdumpsfc.dmp (cdb log: 'Creating C:LitterBoxemp-debugdumpsfc.dmp - mini user dump')`,
			ExceptionCode:  "0xC000001D",
			FaultingModule: "r21c26.dll",
			Stack: []string{
				"000002bf`ad980002 (executed buffer, opcode 07, not in any loaded module)",
				"r21c26!run_payload+0x44 (indirect call into decrypted buffer)",
			},
		},
	}
	if err := Validate(diag, exchanges, false); err != nil {
		t.Fatalf("Validate rejected real annotated CDB output: %v", err)
	}
}

func TestValidateAcceptsParaphrasedCrashCommandWithVerifiedOutput(t *testing.T) {
	recordedCmd := "$cmd=@\"\n.symfix\nsxe c000001d\ng\ng\n.exr -1\nkb\nq\n\"@\nSet-Content C:\\LitterBox\\emp-debug\\cmds_v2.txt -Value $cmd\n& 'C:\\Program Files (x86)\\Windows Kits\\10\\Debuggers\\x64\\cdb.exe' -cf C:\\LitterBox\\emp-debug\\cmds_v2.txt rundll32.exe C:\\LitterBox\\emp-debug\\r4c0.dll,Run"
	recordedOut := "Illegal instruction (0xc000001d)\nFAULTING_MODULE: r4c0.dll\nr4c0!Run+0x20\n00000277`08330022 07 ???"
	exchanges := []Exchange{{Command: recordedCmd, Output: recordedOut}}
	diag := Diagnosis{
		DebuggerEvidence: &Evidence{
			Kind:           KindCrash,
			Tool:           "cdb",
			Command:        "GuestSSH action=exec: cdb -cf cmds_v2.txt rundll32 r4c0.dll,Run -> cdb_v2.txt",
			ExceptionCode:  "0xC000001D",
			FaultingModule: "r4c0.dll",
			Stack:          []string{"r4c0!Run+0x20", "00000277`08330022 07 ???"},
		},
	}
	if err := Validate(diag, exchanges, false); err != nil {
		t.Fatalf("Validate rejected paraphrased command whose output verified: %v", err)
	}
}

func TestValidateRejectsFabricatedCrashFrameOrUnrunCommand(t *testing.T) {
	exchanges := []Exchange{{
		Command: "Get-Process rundll32",
		Output:  "Id ProcessName\n1234 rundll32",
	}}
	// Fabricated cdb command not run via GuestSSH must still fail.
	if err := Validate(Diagnosis{
		SourceFixRequired: true,
		DebuggerEvidence: &Evidence{
			Kind:           KindCrash,
			Tool:           "cdb",
			Command:        "cdb -z C:\\dump.dmp -c \".ecxr; !analyze -v\"\nGet-Process rundll32",
			DumpPath:       `C:\dump.dmp`,
			ExceptionCode:  "0xC0000005",
			FaultingModule: "ntdll.dll",
			Stack:          []string{"ntdll!RtlUserThreadStart"},
		},
	}, exchanges, false); err == nil {
		t.Fatal("Validate accepted fabricated cdb command piggybacked on Get-Process")
	}

	// Real cdb run with a hallucinated stack address must still fail.
	cdbExchanges := []Exchange{{
		Command: "cdb -c \"!analyze -v; kb; q\" sample.exe",
		Output:  "ERROR_CODE: 0xc0000005\nFAULTING_MODULE: sample.exe\nsample!main+0x12",
	}}
	if err := Validate(Diagnosis{
		DebuggerEvidence: &Evidence{
			Kind:           KindCrash,
			Tool:           "cdb",
			Command:        "cdb -c \"!analyze -v; kb; q\" sample.exe",
			ExceptionCode:  "0xC0000005",
			FaultingModule: "sample.exe",
			Stack:          []string{"0000dead`beef0000 (not in output)"},
		},
	}, cdbExchanges, false); err == nil {
		t.Fatal("Validate accepted hallucinated stack frame")
	}
}

func TestValidateAllowsGuestInspectionWithSourceFixWhenOutputRecorded(t *testing.T) {
	cmd := "Get-Content C:\\LitterBox\\Results\\run\\edr_elastic_results.json"
	if err := Validate(Diagnosis{
		SourceFixRequired: true,
		DebuggerEvidence: &Evidence{
			Kind:    KindGuestInspection,
			Tool:    "powershell",
			Command: cmd,
		},
	}, []Exchange{{Command: cmd, Output: `{"exec_status":"exited","exit_code":0}`}}, false); err != nil {
		t.Fatalf("guest_inspection with recorded output rejected: %v", err)
	}

	// Empty recorded output must still fail when source_fix_required=true.
	if err := Validate(Diagnosis{
		SourceFixRequired: true,
		DebuggerEvidence: &Evidence{
			Kind:    KindGuestInspection,
			Tool:    "powershell",
			Command: cmd,
		},
	}, []Exchange{{Command: cmd, Output: ""}}, false); err == nil {
		t.Fatal("guest_inspection with empty output accepted for source_fix_required=true")
	}
}

func TestValidateAcceptsSplitCDBLogReadExchange(t *testing.T) {
	exchanges := []Exchange{
		{
			Command: `cd C:\LitterBox\emp-debug; $rc = ".logopen C:\LitterBox\emp-debug\c43log.txt` + "\ng\n.ecxr\nr\nkb\n.logclose\nq\"; Set-Content cmd43.txt $rc; & 'C:\\Program Files (x86)\\Windows Kits\\10\\Debuggers\\x64\\cdb.exe' -o -g -G -cf cmd43.txt .\\cand43.exe 2>&1 | Out-Null",
			Output:  "",
		},
		{
			Command: `Get-Content C:\LitterBox\emp-debug\c43log.txt -Encoding ASCII | Select-Object -First 25`,
			Output:  "Opened log file 'C:\\LitterBox\\emp-debug\\c43log.txt'\n(1efc.20f4): Access violation - code c0000005 (!!! second chance !!!)\n00000000`00000000 ?? ???\n00007ff7`333e1519 cand43+0x1519\nntdll!NtCreateSection",
		},
	}
	diag := Diagnosis{
		SourceFixRequired: true,
		DebuggerEvidence: &Evidence{
			Kind:           KindCrash,
			Tool:           "cdb",
			Command:        `& 'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe' -o -g -G -cf cmd43.txt .\cand43.exe`,
			DumpPath:       `C:\LitterBox\emp-debug\c43log.txt`,
			ExceptionCode:  "0xC0000005",
			FaultingModule: "cand43.exe+0x1516",
			Stack:          []string{"cand43+0x1519", "ntdll!NtCreateSection"},
		},
	}
	if err := Validate(diag, exchanges, false); err != nil {
		t.Fatalf("Validate rejected split cdb + Get-Content log output: %v", err)
	}

	// Unlinked file output must not satisfy a silent cdb command.
	unlinked := []Exchange{
		{
			Command: `cdb.exe -o -g -G .\cand43.exe 2>&1 | Out-Null`,
			Output:  "",
		},
		{
			Command: `Get-Content C:\LitterBox\emp-debug\other.txt`,
			Output:  "Access violation - code c0000005\ncand43+0x1519\nntdll!NtCreateSection",
		},
	}
	diagNoDump := Diagnosis{
		SourceFixRequired: true,
		DebuggerEvidence: &Evidence{
			Kind:           KindCrash,
			Tool:           "cdb",
			Command:        `cdb.exe -o -g -G .\cand43.exe 2>&1 | Out-Null`,
			ExceptionCode:  "0xC0000005",
			FaultingModule: "cand43.exe",
			Stack:          []string{"cand43+0x1519", "ntdll!NtCreateSection"},
		},
	}
	if err := Validate(diagNoDump, unlinked, false); err == nil {
		t.Fatal("Validate accepted crash output from an unrelated file not referenced by cdb")
	}
}

func TestValidateSplitCDBEdgeCases(t *testing.T) {
	t.Run("spoofed unlinked dump_path cannot bridge silent cdb to unrelated file", func(t *testing.T) {
		exchanges := []Exchange{
			{Command: `cdb.exe -o -g -G .\cand43.exe 2>&1 | Out-Null`, Output: ""},
			{
				Command: `Get-Content C:\LitterBox\emp-debug\other.txt`,
				Output:  "Access violation - code c0000005\ncand43+0x1519\nntdll!NtCreateSection",
			},
		}
		diag := Diagnosis{
			SourceFixRequired: true,
			DebuggerEvidence: &Evidence{
				Kind:           KindCrash,
				Tool:           "cdb",
				Command:        `cdb.exe -o -g -G .\cand43.exe 2>&1 | Out-Null`,
				DumpPath:       `C:\LitterBox\emp-debug\other.txt`,
				ExceptionCode:  "0xC0000005",
				FaultingModule: "cand43.exe",
				Stack:          []string{"cand43+0x1519", "ntdll!NtCreateSection"},
			},
		}
		if err := Validate(diag, exchanges, false); err == nil {
			t.Fatal("Validate accepted spoofed dump_path not referenced by cdb")
		}
	})

	t.Run("stale log read before cdb ran is rejected", func(t *testing.T) {
		exchanges := []Exchange{
			{
				Command: `Get-Content C:\LitterBox\emp-debug\c43log.txt`,
				Output:  "Access violation - code c0000005\ncand43+0x1519\nntdll!NtCreateSection",
			},
			{Command: `cdb.exe -o -g -G -logo C:\LitterBox\emp-debug\c43log.txt .\cand43.exe | Out-Null`, Output: ""},
		}
		diag := Diagnosis{
			SourceFixRequired: true,
			DebuggerEvidence: &Evidence{
				Kind:           KindCrash,
				Tool:           "cdb",
				Command:        `cdb.exe -o -g -G -logo C:\LitterBox\emp-debug\c43log.txt .\cand43.exe`,
				ExceptionCode:  "0xC0000005",
				FaultingModule: "cand43.exe",
				Stack:          []string{"cand43+0x1519", "ntdll!NtCreateSection"},
			},
		}
		if err := Validate(diag, exchanges, false); err == nil {
			t.Fatal("Validate accepted stale log read recorded before cdb ran")
		}
	})

	t.Run("short basename ref does not collide with unrelated suffix filename", func(t *testing.T) {
		exchanges := []Exchange{
			{Command: `cdb.exe -o -g -G -logo C:\LitterBox\emp-debug\a.txt .\cand43.exe | Out-Null`, Output: ""},
			{
				Command: `Get-Content C:\LitterBox\emp-debug\data.txt`,
				Output:  "Access violation - code c0000005\ncand43+0x1519\nntdll!NtCreateSection",
			},
		}
		diag := Diagnosis{
			SourceFixRequired: true,
			DebuggerEvidence: &Evidence{
				Kind:           KindCrash,
				Tool:           "cdb",
				Command:        `cdb.exe -o -g -G -logo C:\LitterBox\emp-debug\a.txt .\cand43.exe`,
				ExceptionCode:  "0xC0000005",
				FaultingModule: "cand43.exe",
				Stack:          []string{"cand43+0x1519", "ntdll!NtCreateSection"},
			},
		}
		if err := Validate(diag, exchanges, false); err == nil {
			t.Fatal("Validate accepted substring collision (a.txt matched data.txt)")
		}
	})

	t.Run("separate cdb runs cannot cross-contaminate exception and stack", func(t *testing.T) {
		exchanges := []Exchange{
			{
				Command: `cdb.exe -o -g -G -logo run1.log .\cand1.exe`,
				Output:  "Access violation - code c0000005\ncand1+0x100",
			},
			{
				Command: `cdb.exe -o -g -G -logo run2.log .\cand2.exe`,
				Output:  "cand2+0x200\nntdll!NtCreateSection",
			},
		}
		diag := Diagnosis{
			SourceFixRequired: true,
			DebuggerEvidence: &Evidence{
				Kind:           KindCrash,
				Tool:           "cdb",
				Command:        `cdb.exe -o -g -G`,
				ExceptionCode:  "0xC0000005",
				FaultingModule: "cand1.exe",
				Stack:          []string{"ntdll!NtCreateSection"},
			},
		}
		if err := Validate(diag, exchanges, false); err == nil {
			t.Fatal("Validate merged outputs across two separate cdb runs")
		}
	})

	t.Run("3-exchange Set-Content script + cdb -cf + paginated Get-Content succeeds without dump_path", func(t *testing.T) {
		exchanges := []Exchange{
			{
				Command: `Set-Content C:\LitterBox\emp-debug\cmd43.txt ".logopen C:\LitterBox\emp-debug\c43log.txt` + "\ng\n.ecxr\nkb\n.logclose\nq\"",
				Output:  "",
			},
			{
				Command: `cdb.exe -o -g -G -cf C:\LitterBox\emp-debug\cmd43.txt .\cand43.exe 2>&1 | Out-Null`,
				Output:  "",
			},
			{
				Command: `Get-Content C:/LitterBox/emp-debug/c43log.txt | Select-Object -First 20`,
				Output:  "(1efc.20f4): Access violation - code c0000005 (!!! second chance !!!)\n00007ff7`333e1519 cand43+0x1519",
			},
			{
				Command: `Get-Content C:\LitterBox\emp-debug\c43log.txt | Select-Object -Skip 20 -First 20`,
				Output:  "00007ff8`12345678 ntdll!NtCreateSection+0x14",
			},
		}
		diag := Diagnosis{
			SourceFixRequired: true,
			DebuggerEvidence: &Evidence{
				Kind:           KindCrash,
				Tool:           "cdb",
				Command:        `cdb.exe -o -g -G -cf C:\LitterBox\emp-debug\cmd43.txt .\cand43.exe`,
				ExceptionCode:  "0xC0000005",
				FaultingModule: "cand43.exe+0x1519",
				Stack:          []string{"cand43+0x1519", "ntdll!NtCreateSection"},
			},
		}
		if err := Validate(diag, exchanges, false); err != nil {
			t.Fatalf("Validate rejected 3-exchange script + paginated log read: %v", err)
		}
	})

	t.Run("shell redirection without space and colon flag prefix link cleanly", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			cmd  string
		}{
			{name: "redir no space", cmd: `cdb.exe -o -g -G .\cand43.exe >C:\LitterBox\emp-debug\crash.log 2>&1`},
			{name: "colon flag", cmd: `cdb.exe -o -g -G -logo:C:\LitterBox\emp-debug\crash.log .\cand43.exe | Out-Null`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				exchanges := []Exchange{
					{Command: tc.cmd, Output: ""},
					{
						Command: `Get-Content C:\LitterBox\emp-debug\crash.log`,
						Output:  "Access violation - code c0000005\ncand43+0x1519\nntdll!NtCreateSection",
					},
				}
				diag := Diagnosis{
					SourceFixRequired: true,
					DebuggerEvidence: &Evidence{
						Kind:           KindCrash,
						Tool:           "cdb",
						Command:        tc.cmd,
						ExceptionCode:  "0xC0000005",
						FaultingModule: "cand43.exe",
						Stack:          []string{"cand43+0x1519", "ntdll!NtCreateSection"},
					},
				}
				if err := Validate(diag, exchanges, false); err != nil {
					t.Fatalf("Validate rejected %s: %v", tc.name, err)
				}
			})
		}
	})
}

func TestNormalizeExceptionCode(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"0xC0000005", "c0000005"},
		{"-1073741819", "c0000005"},
		{"-1073741795", "c000001d"},
		{"-2147483648", "80000000"},
		{"-1", "ffffffff"},
		// Out-of-range 64-bit negative value must not be silently truncated.
		{"-9223372036854775808", "-9223372036854775808"},
	}
	for _, tc := range cases {
		if got := normalizeExceptionCode(tc.in); got != tc.want {
			t.Errorf("normalizeExceptionCode(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
