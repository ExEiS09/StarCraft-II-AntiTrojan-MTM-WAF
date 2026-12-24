#!/bin/sh
set -eu
cd "$(dirname "$0")"
mkdir -p build
make_import() {
 dll="$1"; shift
 printf 'LIBRARY %s.dll\nEXPORTS\n' "$dll" > "build/$dll.def"
 : > "build/$dll.c"
 for sym in "$@"; do printf ' %s\n' "$sym" >> "build/$dll.def"; printf 'void %s(void) {}\n' "$sym" >> "build/$dll.c"; done
 gcc -c -mabi=ms -fno-stack-protector -fno-asynchronous-unwind-tables -fno-ident -fno-pic "build/$dll.c" -o "build/$dll.o"
 objcopy -O pe-x86-64 "build/$dll.o" "build/$dll-win.o"
 ld -mi386pep --dll --entry 0 --out-implib "build/lib$dll.a" -o "build/$dll-placeholder.dll" "build/$dll-win.o" "build/$dll.def"
}
make_import KERNEL32 GetModuleHandleW GetProcessHeap HeapAlloc HeapFree ExitProcess InitializeProcThreadAttributeList UpdateProcThreadAttribute DeleteProcThreadAttributeList CreateJobObjectW SetInformationJobObject IsProcessInJob TerminateJobObject TerminateProcess ResumeThread GetWindowsDirectoryW GetTempPathW CreateDirectoryW WriteFile DeleteFileW RemoveDirectoryW ResetEvent CancelIoEx GetOverlappedResult ReadDirectoryChangesW CreateFileW ReadFile CloseHandle GetFileSizeEx GetTickCount64 LoadLibraryExW GetProcAddress FreeLibrary GetLastError GetCommandLineW CreateEventW CreateThread SetEvent WaitForSingleObject Sleep SetEnvironmentVariableW GetFileAttributesW CreateProcessW CreateToolhelp32Snapshot Process32FirstW Process32NextW OpenProcess QueryFullProcessImageNameW GetCurrentProcessId SetLastError GetCurrentProcess OpenEventW WaitForMultipleObjects GetExitCodeProcess GetModuleFileNameW LocalFree FindFirstFileW FindNextFileW FindClose GetEnvironmentVariableW GetSystemDirectoryW GetFileInformationByHandle AllocConsole FreeConsole GetStdHandle WriteConsoleW GetSystemTimeAsFileTime CreateFileMappingW OpenFileMappingW MapViewOfFile UnmapViewOfFile
make_import ADVAPI32 OpenProcessToken GetTokenInformation ConvertSidToStringSidW FreeSid EqualSid IsValidSid GetSidSubAuthorityCount GetSidSubAuthority
make_import SHELL32 ShellExecuteExW CommandLineToArgvW
make_import OLE32 CoInitializeEx CoUninitialize CoTaskMemFree
make_import USERENV CreateAppContainerProfile DeleteAppContainerProfile GetAppContainerFolderPath
make_import FWPUCLNT FwpmEngineOpen0 FwpmEngineClose0 FwpmTransactionBegin0 FwpmTransactionCommit0 FwpmTransactionAbort0 FwpmGetAppIdFromFileName0 FwpmSubLayerAdd0 FwpmFilterAdd0 FwpmFilterGetById0 FwpmFreeMemory0 FwpmEngineGetOption0 FwpmNetEventCreateEnumHandle0 FwpmNetEventEnum0 FwpmNetEventDestroyEnumHandle0
make_import IPHLPAPI GetAdaptersAddresses GetExtendedTcpTable GetExtendedUdpTable
make_import USER32 MessageBoxW RegisterClassW CreateWindowExW DefWindowProcW DispatchMessageW SendMessageW DestroyWindow GetMessageW TranslateMessage ShowWindow UpdateWindow SetWindowTextW EnableWindow SetTimer KillTimer LoadCursorW IsDialogMessageW
make_import GDI32 GetStockObject
make_import WINHTTP WinHttpOpen WinHttpConnect WinHttpOpenRequest WinHttpSetTimeouts WinHttpSetOption WinHttpSendRequest WinHttpReceiveResponse WinHttpQueryHeaders WinHttpReadData WinHttpCloseHandle
make_import WS2_32 WSAStartup WSACleanup socket accept bind listen connect getsockname getpeername setsockopt getsockopt select send recv shutdown closesocket ioctlsocket WSAGetLastError
make_import BCRYPT BCryptOpenAlgorithmProvider BCryptCreateHash BCryptHashData BCryptFinishHash BCryptDestroyHash BCryptCloseAlgorithmProvider BCryptGenRandom
gcc -c -Os -mabi=ms -fshort-wchar -ffreestanding -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables -fno-ident -fno-pic -mcmodel=large -Wall -Wextra -Wno-unused-function main.c -o build/main.o
python3 elf_to_coff.py build/main.o build/main-win.o
ld -mi386pep --subsystem windows --entry entry --dynamicbase --nxcompat --high-entropy-va -o TheSepGuard-v0.46.1-Alpha-RU.exe build/main-win.o build/libKERNEL32.a build/libUSER32.a build/libGDI32.a build/libBCRYPT.a build/libWS2_32.a build/libWINHTTP.a build/libIPHLPAPI.a build/libADVAPI32.a build/libSHELL32.a build/libOLE32.a build/libUSERENV.a build/libFWPUCLNT.a
file TheSepGuard-v0.46.1-Alpha-RU.exe
