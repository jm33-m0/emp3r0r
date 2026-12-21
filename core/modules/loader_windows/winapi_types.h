#ifndef STAGED_LOADER_WINAPI_TYPES_H
#define STAGED_LOADER_WINAPI_TYPES_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <winsvc.h>

/*
 * Loader-only Win32 entry points. None are linked from an import library:
 * wl_winapi_init resolves each by DJB2 hash from the PEB export tables.
 */
typedef struct wl_winapi {
  __typeof__(&CreateProcessW) create_process_w;
  __typeof__(&ResumeThread) resume_thread;
  __typeof__(&TerminateProcess) terminate_process;
  __typeof__(&GetExitCodeProcess) get_exit_code_process;
  __typeof__(&CreateEventW) create_event_w;
  __typeof__(&SetEvent) set_event;
  __typeof__(&GetTickCount) get_tick_count;
  __typeof__(&GetModuleFileNameW) get_module_file_name_w;
  __typeof__(&GetSystemDirectoryW) get_system_directory_w;
  __typeof__(&GetFileAttributesW) get_file_attributes_w;
  __typeof__(&GetCommandLineW) get_command_line_w;
  __typeof__(&TlsAlloc) tls_alloc;
  __typeof__(&TlsFree) tls_free;
  __typeof__(&TlsSetValue) tls_set_value;
  __typeof__(&DisableThreadLibraryCalls) disable_thread_library_calls;
  __typeof__(&WaitForDebugEvent) wait_for_debug_event;
  __typeof__(&ContinueDebugEvent) continue_debug_event;
  __typeof__(&DebugActiveProcessStop) debug_active_process_stop;
  __typeof__(&VirtualAllocEx) virtual_alloc_ex;
  __typeof__(&VirtualProtectEx) virtual_protect_ex;
  __typeof__(&VirtualFreeEx) virtual_free_ex;
  __typeof__(&WriteProcessMemory) write_process_memory;
  __typeof__(&QueueUserAPC) queue_user_apc;
  __typeof__(&CreateRemoteThread) create_remote_thread;
  __typeof__(&LoadLibraryA) load_library_a;
  __typeof__(&GetProcAddress) get_proc_address;

  __typeof__(&OpenSCManagerW) open_sc_manager_w;
  __typeof__(&CreateServiceW) create_service_w;
  __typeof__(&OpenServiceW) open_service_w;
  __typeof__(&CloseServiceHandle) close_service_handle;
  __typeof__(&StartServiceW) start_service_w;
  __typeof__(&ControlService) control_service;
  __typeof__(&DeleteService) delete_service;
  __typeof__(&QueryServiceStatus) query_service_status;
  __typeof__(&RegisterServiceCtrlHandlerExW) register_service_ctrl_handler_ex_w;
  __typeof__(&SetServiceStatus) set_service_status;
  __typeof__(&StartServiceCtrlDispatcherW) start_service_ctrl_dispatcher_w;
} wl_winapi;

extern wl_winapi g_wl;

int wl_winapi_init(void);

#endif
