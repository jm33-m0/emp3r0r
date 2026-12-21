#ifndef STAGED_LOADER_WINAPI_H
#define STAGED_LOADER_WINAPI_H

#include "pico_container.h"
#include "winapi_types.h"

#define CreateProcessW g_wl.create_process_w
#define ResumeThread g_wl.resume_thread
#define TerminateProcess g_wl.terminate_process
#define GetExitCodeProcess g_wl.get_exit_code_process
#define CreateEventW g_wl.create_event_w
#define SetEvent g_wl.set_event
#define GetTickCount g_wl.get_tick_count
#define GetModuleFileNameW g_wl.get_module_file_name_w
#define GetSystemDirectoryW g_wl.get_system_directory_w
#define GetFileAttributesW g_wl.get_file_attributes_w
#define GetCommandLineW g_wl.get_command_line_w
#define TlsAlloc g_wl.tls_alloc
#define TlsFree g_wl.tls_free
#define TlsSetValue g_wl.tls_set_value
#define DisableThreadLibraryCalls g_wl.disable_thread_library_calls
#define WaitForDebugEvent g_wl.wait_for_debug_event
#define ContinueDebugEvent g_wl.continue_debug_event
#define DebugActiveProcessStop g_wl.debug_active_process_stop
#define VirtualAllocEx g_wl.virtual_alloc_ex
#define VirtualProtectEx g_wl.virtual_protect_ex
#define VirtualFreeEx g_wl.virtual_free_ex
#define WriteProcessMemory g_wl.write_process_memory
#define QueueUserAPC g_wl.queue_user_apc
#define CreateRemoteThread g_wl.create_remote_thread
#define LoadLibraryA g_wl.load_library_a
#define GetProcAddress g_wl.get_proc_address

#define OpenSCManagerW g_wl.open_sc_manager_w
#define CreateServiceW g_wl.create_service_w
#define OpenServiceW g_wl.open_service_w
#define CloseServiceHandle g_wl.close_service_handle
#define StartServiceW g_wl.start_service_w
#define ControlService g_wl.control_service
#define DeleteService g_wl.delete_service
#define QueryServiceStatus g_wl.query_service_status
#define RegisterServiceCtrlHandlerExW g_wl.register_service_ctrl_handler_ex_w
#define SetServiceStatus g_wl.set_service_status
#define StartServiceCtrlDispatcherW g_wl.start_service_ctrl_dispatcher_w

int wl_pico_import_ops(pico_import_ops *ops);

#endif
