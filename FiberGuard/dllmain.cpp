#include <stdarg.h>


#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include <stdio.h>
#include <string.h>

#pragma intrinsic(_AddressOfReturnAddress)

using SwitchToFiberFn = VOID(WINAPI*)(LPVOID);

using ConvertThreadToFiberFn = LPVOID(WINAPI*)(LPVOID);

static ConvertThreadToFiberFn g_originalConvert = nullptr;
static PVOID volatile* g_convertSlot = nullptr;

static constexpr DWORD CONVERT_THREAD_TO_FIBER_RVA = 0x581194;

static SwitchToFiberFn g_original = nullptr;
static PVOID volatile* g_slot = nullptr;
static char g_logPath[MAX_PATH] = {};
static volatile LONG g_started = 0;
static volatile LONG g_calls = 0;

//логирование - глобальный флаг
static bool g_loggingEnabled = false;

#include <shellapi.h>
#include <wchar.h>

#pragma comment(lib, "Shell32.lib")

static bool IsFaberLogEnabled()
{
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);

    if (argv == nullptr)
        return false;

    bool enabled = false;

    for (int i = 1; i < argc; ++i)
    {
        if (_wcsicmp(argv[i], L"-faberlog") == 0)
        {
            enabled = true;
            break;
        }
    }

    LocalFree(argv);
    return enabled;
}

static constexpr DWORD FIBER_POINTER_RVA = 0x5811A0;

void Log(const char* format, ...)
{
    if (!g_loggingEnabled)
        return;

    char buffer[512];

    va_list args;
    va_start(args, format);
    vsprintf_s(buffer, sizeof(buffer), format, args);
    va_end(args);

    HANDLE file = CreateFileA(
        g_logPath,
        FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );

    if (file != INVALID_HANDLE_VALUE)
    {
        DWORD written;
        WriteFile(file, buffer, (DWORD)strlen(buffer),
            &written, nullptr);
        CloseHandle(file);
    }
}

void SetLogPath()
{
    GetModuleFileNameA(nullptr, g_logPath, MAX_PATH);

    char* p = strrchr(g_logPath, '\\');

    if (p)
        *(p + 1) = '\0';

    strcat_s(g_logPath, MAX_PATH, "FiberGuard.log");
}

bool IsValidGameAddress(HMODULE exe, DWORD rva)
{
    auto dos = (IMAGE_DOS_HEADER*)exe;

    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE)
        return false;

    auto nt = (IMAGE_NT_HEADERS32*)((BYTE*)exe + dos->e_lfanew);

    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
        return false;

    return rva + sizeof(PVOID) <= nt->OptionalHeader.SizeOfImage;
}

LPVOID WINAPI HookConvertThreadToFiber(LPVOID parameter)
{
    LPVOID result = g_originalConvert(parameter);

    if (result == nullptr)
    {
        DWORD error = GetLastError();

        if (error == ERROR_ALREADY_FIBER)
        {
            LPVOID currentFiber = GetCurrentFiber();

            if (currentFiber != nullptr)
            {
                Log(
                    "[FIX] ConvertThreadToFiber returned NULL; "
                    "ERROR_ALREADY_FIBER. Using current fiber: %p "
                    "Thread=%lu\r\n",
                    currentFiber,
                    GetCurrentThreadId()
                );

                return currentFiber;
            }
        }

        Log(
            "[ERROR] ConvertThreadToFiber failed. "
            "Error=%lu Thread=%lu\r\n",
            error,
            GetCurrentThreadId()
        );
    }

    return result;
}

bool InstallPointerHook(
    PVOID volatile* slot,
    PVOID original,
    PVOID replacement,
    const char* name)
{
    DWORD oldProtect = 0;

    if (!VirtualProtect(
        (PVOID)slot,
        sizeof(PVOID),
        PAGE_READWRITE,
        &oldProtect))
    {
        Log("[ERROR] %s: VirtualProtect failed: %lu\r\n",
            name, GetLastError());
        return false;
    }

    PVOID previous = InterlockedCompareExchangePointer(
        slot,
        replacement,
        original
    );

    DWORD ignored = 0;

    VirtualProtect(
        (PVOID)slot,
        sizeof(PVOID),
        oldProtect,
        &ignored
    );

    if (previous != original)
    {
        Log("[ERROR] %s: pointer changed unexpectedly: %p\r\n",
            name, previous);
        return false;
    }

    Log("[SUCCESS] %s hook installed\r\n", name);
    return true;
}

VOID WINAPI HookSwitchToFiber(LPVOID fiber)
{
 /*   DWORD object = 0;
    __asm mov object, esi;

    LONG number = InterlockedIncrement(&g_calls);

    DWORD* stack = (DWORD*)_AddressOfReturnAddress();

    DWORD wrapperReturn = stack[0];
    DWORD gameCaller = stack[2];

    Log(
        "[SWITCH %ld] Thread=%lu Fiber=%p Wrapper=%08lX Caller=%08lX\r\n",
        number,
        GetCurrentThreadId(),
        fiber,
        wrapperReturn,
        gameCaller
    );

    if (fiber == nullptr)
    {
        DWORD parentFiber = 0;
        DWORD childFiber = 0;
        SIZE_T bytes = 0;

        if (object)
        {
            ReadProcessMemory(
                GetCurrentProcess(),
                (LPCVOID)(object + 0x1AC),
                &parentFiber,
                sizeof(parentFiber),
                &bytes
            );

            bytes = 0;

            ReadProcessMemory(
                GetCurrentProcess(),
                (LPCVOID)(object + 0x1B0),
                &childFiber,
                sizeof(childFiber),
                &bytes
            );
        }

        Log(
            "[NULL DETAILS] Object=%08lX Parent=%08lX Child=%08lX\r\n",
            object,
            parentFiber,
            childFiber
        );
    }

    // Передаем управление оригинальной функции.
    g_original(fiber);*/
    static DWORD lastFiber = 0;
    static DWORD lastCaller = 0;
    static LONG repeatCount = 0;

    DWORD* stack = (DWORD*)_AddressOfReturnAddress();
    DWORD caller = stack[2];

    if ((DWORD)fiber == lastFiber && caller == lastCaller)
    {
        ++repeatCount;

        if (repeatCount == 1 ||
            (repeatCount % 10000) == 0)
        {
            Log("[REPEAT] Thread=%lu Fiber=%p Caller=%08lX Count=%ld\r\n",
                GetCurrentThreadId(), fiber, caller, repeatCount);
        }
    }
    else
    {
        lastFiber = (DWORD)fiber;
        lastCaller = caller;
        repeatCount = 0;

        Log("[SWITCH] Thread=%lu Fiber=%p Caller=%08lX\r\n",
            GetCurrentThreadId(), fiber, caller);
    }

    g_original(fiber);
}

DWORD WINAPI InitializePlugin(LPVOID)
{
    //g_loggingEnabled = IsFaberLogEnabled();

    //SetLogPath();

    Log("\r\n========== FiberGuard 2.0 ==========\r\n");
    Log("Initialization started\r\n");

    HMODULE exe = GetModuleHandleA(nullptr);

    if (!exe)
    {
        Log("ERROR: Cannot find EXE module\r\n");
        return 0;
    }

    Log("EXE base: %p\r\n", exe);

    if (!IsValidGameAddress(exe, FIBER_POINTER_RVA))
    {
        Log("ERROR: RVA is outside EXE image\r\n");
        return 0;
    }

    g_slot = (PVOID volatile*)((BYTE*)exe + FIBER_POINTER_RVA);

    MEMORY_BASIC_INFORMATION mbi{};

    if (!VirtualQuery((PVOID)g_slot, &mbi, sizeof(mbi)) ||
        mbi.State != MEM_COMMIT)
    {
        Log("ERROR: Pointer memory is not committed\r\n");
        return 0;
    }

    Log("Pointer slot: %p\r\n", (PVOID)g_slot);

    HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
    HMODULE kernelbase = GetModuleHandleA("KernelBase.dll");

    FARPROC api1 = kernel32
        ? GetProcAddress(kernel32, "SwitchToFiber")
        : nullptr;

    FARPROC api2 = kernelbase
        ? GetProcAddress(kernelbase, "SwitchToFiber")
        : nullptr;

    Log("Kernel32 SwitchToFiber: %p\r\n", api1);
    Log("KernelBase SwitchToFiber: %p\r\n", api2);

    FARPROC convertApi = kernel32
        ? GetProcAddress(kernel32, "ConvertThreadToFiber")
        : nullptr;

    if (!convertApi)
    {
        Log("ERROR: Cannot find ConvertThreadToFiber\r\n");
        return 0;
    }

    if (!IsValidGameAddress(exe, CONVERT_THREAD_TO_FIBER_RVA))
    {
        Log("ERROR: ConvertThreadToFiber RVA is invalid\r\n");
        return 0;
    }

    g_convertSlot =
        (PVOID volatile*)((BYTE*)exe + CONVERT_THREAD_TO_FIBER_RVA);

    // Ждем инициализации указателя игрой, максимум 30 секунд.
    PVOID current = nullptr;
    PVOID currentConvert = nullptr;

    for (int i = 0; i < 300; ++i)
    {
        SIZE_T bytesRead = 0;

        if (!ReadProcessMemory(
            GetCurrentProcess(),
            (LPCVOID)g_slot,
            &current,
            sizeof(current),
            &bytesRead) || bytesRead != sizeof(current))
        {
            Log("ERROR: Cannot read SwitchToFiber pointer\r\n");
            return 0;
        }

        bytesRead = 0;

        if (!ReadProcessMemory(
            GetCurrentProcess(),
            (LPCVOID)g_convertSlot,
            &currentConvert,
            sizeof(currentConvert),
            &bytesRead) || bytesRead != sizeof(currentConvert))
        {
            Log("ERROR: Cannot read ConvertThreadToFiber pointer\r\n");
            return 0;
        }

        if ((current == (PVOID)api1 || current == (PVOID)api2) &&
            currentConvert == (PVOID)convertApi)
        {
            break;
        }

        Sleep(100);
    }

    if (!current || currentConvert != (PVOID)convertApi ||
        (current != (PVOID)api1 && current != (PVOID)api2))
    {
        Log("ERROR: Windows API pointers do not match\r\n");
        return 0;
    }

    Log("Game pointer value: %p\r\n", current);

    g_original = (SwitchToFiberFn)current;
    g_originalConvert = (ConvertThreadToFiberFn)currentConvert;

    if (!InstallPointerHook(
        g_convertSlot,
        (PVOID)g_originalConvert,
        (PVOID)&HookConvertThreadToFiber,
        "ConvertThreadToFiber"))
    {
        return 0;
    }

    if (!InstallPointerHook(
        g_slot,
        (PVOID)g_original,
        (PVOID)&HookSwitchToFiber,
        "SwitchToFiber"))
    {
        Log("WARNING: ConvertThreadToFiber hook remains installed\r\n");
        return 0;
    }

    Log("All hooks installed successfully\r\n");

    return 0;
}

void StartPlugin()
{
    if (InterlockedCompareExchange(&g_started, 1, 0) != 0)
        return;

    g_loggingEnabled = IsFaberLogEnabled();

    if (g_loggingEnabled)
        SetLogPath();

    HANDLE thread = CreateThread(
        nullptr, 0, InitializePlugin, nullptr, 0, nullptr
    );

    if (thread)
    {
        CloseHandle(thread);
    }
    else
    {
        InterlockedExchange(&g_started, 0);
    }
}

extern "C" __declspec(dllexport)
void InitializeASI()
{
    StartPlugin();
}

BOOL APIENTRY DllMain(
    HMODULE hModule,
    DWORD reason,
    LPVOID reserved)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(hModule);
        StartPlugin();
    }

    return TRUE;
}
