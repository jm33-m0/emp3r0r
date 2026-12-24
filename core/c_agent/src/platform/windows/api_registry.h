#ifndef C2_WINDOWS_API_REGISTRY_H
#define C2_WINDOWS_API_REGISTRY_H

/*
 * The single list of Windows entry points the agent resolves. Each entry is
 * (Win32 name, table field, DJB2 hash). Platform files include api.h, which
 * expands these lists into the table, the redirects and the resolver.
 */

#define C2_KERNEL32_APIS(X)                                                    \
  X(CloseHandle, close_handle, C2_HASH_CLOSEHANDLE)                            \
  X(CreateDirectoryA, create_directory_a, C2_HASH_CREATEDIRECTORYA)            \
  X(CreateEventA, create_event_a, C2_HASH_CREATEEVENTA)                        \
  X(CreateFileA, create_file_a, C2_HASH_CREATEFILEA)                           \
  X(CreateThread, create_thread, C2_HASH_CREATETHREAD)                         \
  X(DeleteFileA, delete_file_a, C2_HASH_DELETEFILEA)                           \
  X(ExitProcess, exit_process, C2_HASH_EXITPROCESS)                            \
  X(FindClose, find_close, C2_HASH_FINDCLOSE)                                  \
  X(FindFirstFileA, find_first_file_a, C2_HASH_FINDFIRSTFILEA)                 \
  X(FindNextFileA, find_next_file_a, C2_HASH_FINDNEXTFILEA)                    \
  X(FlushInstructionCache, flush_instruction_cache,                            \
    C2_HASH_FLUSHINSTRUCTIONCACHE)                                             \
  X(GetCommandLineA, get_command_line_a, C2_HASH_GETCOMMANDLINEA)              \
  X(GetComputerNameA, get_computer_name_a, C2_HASH_GETCOMPUTERNAMEA)           \
  X(GetCurrentDirectoryA, get_current_directory_a,                             \
    C2_HASH_GETCURRENTDIRECTORYA)                                              \
  X(GetCurrentProcess, get_current_process, C2_HASH_GETCURRENTPROCESS)         \
  X(GetCurrentProcessId, get_current_process_id, C2_HASH_GETCURRENTPROCESSID)  \
  X(GetEnvironmentVariableA, get_environment_variable_a,                       \
    C2_HASH_GETENVIRONMENTVARIABLEA)                                           \
  X(GetFileAttributesA, get_file_attributes_a, C2_HASH_GETFILEATTRIBUTESA)     \
  X(GetFileInformationByHandle, get_file_information_by_handle,                \
    C2_HASH_GETFILEINFORMATIONBYHANDLE)                                        \
  X(GetFileSizeEx, get_file_size_ex, C2_HASH_GETFILESIZEEX)                    \
  X(GetLastError, get_last_error, C2_HASH_GETLASTERROR)                        \
  X(GetSystemDirectoryA, get_system_directory_a, C2_HASH_GETSYSTEMDIRECTORYA)  \
  X(GetSystemInfo, get_system_info, C2_HASH_GETSYSTEMINFO)                     \
  X(GetSystemTimeAsFileTime, get_system_time_as_file_time,                     \
    C2_HASH_GETSYSTEMTIMEASFILETIME)                                           \
  X(GetTickCount64, get_tick_count64, C2_HASH_GETTICKCOUNT64)                  \
  X(GetTimeZoneInformation, get_time_zone_information,                         \
    C2_HASH_GETTIMEZONEINFORMATION)                                            \
  X(MoveFileExA, move_file_ex_a, C2_HASH_MOVEFILEEXA)                          \
  X(MultiByteToWideChar, multi_byte_to_wide_char, C2_HASH_MULTIBYTETOWIDECHAR) \
  X(WideCharToMultiByte, wide_char_to_multi_byte, C2_HASH_WIDECHARTOMULTIBYTE) \
  X(ReadFile, read_file, C2_HASH_READFILE)                                     \
  X(ResetEvent, reset_event, C2_HASH_RESETEVENT)                               \
  X(SetEvent, set_event, C2_HASH_SETEVENT)                                     \
  X(SetCurrentDirectoryA, set_current_directory_a,                             \
    C2_HASH_SETCURRENTDIRECTORYA)                                              \
  X(SetFilePointerEx, set_file_pointer_ex, C2_HASH_SETFILEPOINTEREX)           \
  X(Sleep, sleep, C2_HASH_SLEEP)                                               \
  X(VirtualAlloc, virtual_alloc, C2_HASH_VIRTUALALLOC)                         \
  X(VirtualFree, virtual_free, C2_HASH_VIRTUALFREE)                            \
  X(VirtualProtect, virtual_protect, C2_HASH_VIRTUALPROTECT)                   \
  X(VirtualQuery, virtual_query, C2_HASH_VIRTUALQUERY)                         \
  X(WaitForSingleObject, wait_for_single_object, C2_HASH_WAITFORSINGLEOBJECT)  \
  X(WriteFile, write_file, C2_HASH_WRITEFILE)

#define C2_ADVAPI32_APIS(X)                                                    \
  X(GetUserNameA, get_user_name_a, C2_HASH_GETUSERNAMEA)                       \
  X(OpenProcessToken, open_process_token, C2_HASH_OPENPROCESSTOKEN)            \
  X(GetTokenInformation, get_token_information, C2_HASH_GETTOKENINFORMATION)   \
  X(LogonUserA, logon_user_a, C2_HASH_LOGONUSERA)                              \
  X(DuplicateTokenEx, duplicate_token_ex, C2_HASH_DUPLICATETOKENEX)            \
  X(ImpersonateLoggedOnUser, impersonate_logged_on_user,                       \
    C2_HASH_IMPERSONATELOGGEDONUSER)                                           \
  X(RevertToSelf, revert_to_self, C2_HASH_REVERTTOSELF)

#define C2_IPHLPAPI_APIS(X)                                                    \
  X(GetAdaptersAddresses, get_adapters_addresses, C2_HASH_GETADAPTERSADDRESSES)

#define C2_WS2_32_APIS(X)                                                      \
  X(WSAStartup, wsa_startup, C2_HASH_WSASTARTUP)                               \
  X(WSAGetLastError, wsa_get_last_error, C2_HASH_WSAGETLASTERROR)              \
  X(closesocket, closesocket, C2_HASH_CLOSESOCKET)                             \
  X(select, select, C2_HASH_SELECT)                                            \
  X(recv, recv, C2_HASH_RECV)                                                  \
  X(send, send, C2_HASH_SEND)                                                  \
  X(shutdown, shutdown, C2_HASH_SHUTDOWN)                                      \
  X(htonl, htonl, C2_HASH_HTONL)                                               \
  X(inet_ntop, inet_ntop, C2_HASH_INET_NTOP)                                   \
  X(ioctlsocket, ioctlsocket, C2_HASH_IOCTLSOCKET)                             \
  X(setsockopt, setsockopt, C2_HASH_SETSOCKOPT)                                \
  X(getsockopt, getsockopt, C2_HASH_GETSOCKOPT)                                \
  X(socket, socket, C2_HASH_SOCKET)                                            \
  X(connect, connect, C2_HASH_CONNECT)                                         \
  X(getaddrinfo, getaddrinfo, C2_HASH_GETADDRINFO)                             \
  X(freeaddrinfo, freeaddrinfo, C2_HASH_FREEADDRINFO)

#define C2_BCRYPT_APIS(X)                                                      \
  X(BCryptGenRandom, bcrypt_gen_random, C2_HASH_BCRYPTGENRANDOM)

#endif
