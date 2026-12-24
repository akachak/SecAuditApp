// SecAuditApp: локальные администраторы, удалённый доступ, сетевые ресурсы, антивирус и ПО.
// Заменяет стандартный SecAuditApp.cpp из шаблона Windows Desktop Application.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <commctrl.h>
#include <lm.h>
#include <sddl.h>
#include <tlhelp32.h>
#include <winnetwk.h>
#include <winspool.h>
#include <wscapi.h>
#ifdef _MSC_VER
#include <iwscapi.h>
#endif
#include <wbemidl.h>
#include <oleauto.h>
#include <winevt.h>
#include <aclapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shlguid.h>
#include <wintrust.h>
#include <softpub.h>
#ifdef _MSC_VER
#include <taskschd.h>
#endif
#include <cwchar>

#include <algorithm>
#include <chrono>
#include <exception>
#include <future>
#include <memory>
#include <map>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#ifdef _MSC_VER
#pragma comment(lib, "Comctl32.lib")
#pragma comment(lib, "Netapi32.lib")
#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Mpr.lib")
#pragma comment(lib, "Winspool.lib")
#pragma comment(lib, "Ws2_32.lib")
#pragma comment(lib, "Wscapi.lib")
#pragma comment(lib, "Ole32.lib")
#pragma comment(lib, "OleAut32.lib")
#pragma comment(lib, "Wbemuuid.lib")
#pragma comment(lib, "Wevtapi.lib")
#pragma comment(lib, "Shell32.lib")
#pragma comment(lib, "Uuid.lib")
#pragma comment(lib, "Wintrust.lib")
#pragma comment(lib, "Taskschd.lib")
#endif

namespace {
    constexpr wchar_t WindowClass[] = L"SecAuditApp.Main";
    constexpr int ScanButton = 2101;
    constexpr int SoftwareMatchesButton = 2102;
    constexpr int SoftwareInventoryButton = 2103;
    constexpr int SoftwareIssuesButton = 2104;
    constexpr int RuleAddButton = 2110, RuleEditButton = 2111, RuleDeleteButton = 2112,
        RuleClearButton = 2113, RuleResetButton = 2114;
    constexpr int StartupMatchesButton = 2120, StartupInventoryButton = 2121, StartupIssuesButton = 2122, StartupSourceCombo = 2123;
    constexpr UINT_PTR ScanTimer = 1;
    constexpr DWORD PageBytes = 16 * 1024;

    struct NetFree {
        void operator()(BYTE* p) const noexcept { NetApiBufferFree(p); }
    };
    using NetBuffer = std::unique_ptr<BYTE, NetFree>;

    struct Account {
        std::wstring name;
        std::wstring type;
        std::wstring state = L"Нет локальных данных";
        std::wstring password = L"Нет локальных данных";
        std::wstring sid;
        bool review = false;
        bool unknown = false;
    };

    struct ScanResult {
        std::vector<Account> accounts;
        std::wstring error;
    };

    struct Name {
        std::wstring account;
        std::wstring domain;
        SID_NAME_USE type = SidTypeUnknown;
    };

    std::wstring ErrorCode(const wchar_t* api, DWORD code)
    {
        return std::wstring(api) + L": код " + std::to_wstring(code);
    }

    Name ResolveSid(PSID sid)
    {
        Name name;
        DWORD accountSize = 0;
        DWORD domainSize = 0;
        LookupAccountSidW(nullptr, sid, nullptr, &accountSize, nullptr, &domainSize, &name.type);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || accountSize == 0) return Name{};

        std::vector<wchar_t> account(accountSize);
        std::vector<wchar_t> domain((std::max)(domainSize, 1UL));
        domainSize = static_cast<DWORD>(domain.size());
        if (!LookupAccountSidW(nullptr, sid, account.data(), &accountSize,
            domain.data(), &domainSize, &name.type)) return Name{};
        name.account = account.data();
        name.domain = domain.data();
        return name;
    }

    std::wstring SidString(PSID sid)
    {
        LPWSTR raw = nullptr;
        if (!ConvertSidToStringSidW(sid, &raw)) return L"SID недоступен";
        std::unique_ptr<wchar_t, decltype(&LocalFree)> text(raw, &LocalFree);
        return text.get();
    }

    Account InspectMember(PSID sid, const std::wstring& localComputer)
    {
        Account row;
        row.sid = SidString(sid);
        const Name name = ResolveSid(sid);
        if (name.account.empty()) {
            row.name = L"Имя не разрешено";
            row.type = L"Неизвестно";
            row.unknown = true;
            return row;
        }

        row.name = name.domain.empty() ? name.account : name.domain + L"\\" + name.account;
        if (name.type == SidTypeGroup || name.type == SidTypeAlias || name.type == SidTypeWellKnownGroup) {
            row.type = L"Группа";
            row.state = L"Состав не раскрыт";
            row.password = L"—";
            row.unknown = true;
            return row;
        }
        if (name.type != SidTypeUser) {
            row.type = L"Другой участник";
            row.unknown = true;
            return row;
        }
        if (CompareStringOrdinal(name.domain.c_str(), -1, localComputer.c_str(), -1, TRUE) != CSTR_EQUAL) {
            row.type = L"Внешняя учётка";
            row.unknown = true;
            return row;
        }

        row.type = L"Локальная учётка";
        LPBYTE raw = nullptr;
        const NET_API_STATUS status = NetUserGetInfo(nullptr, name.account.c_str(), 23, &raw);
        const NetBuffer data(raw);
        if (status != NERR_Success || !data) {
            row.state = ErrorCode(L"NetUserGetInfo", status);
            row.unknown = true;
            return row;
        }
        const auto* user = reinterpret_cast<const USER_INFO_23*>(data.get());
        if (!user->usri23_user_sid || !EqualSid(sid, user->usri23_user_sid)) {
            row.state = L"SID учётки изменился";
            row.unknown = true;
            return row;
        }
        const bool disabled = (user->usri23_flags & UF_ACCOUNTDISABLE) != 0;
        const bool optional = (user->usri23_flags & UF_PASSWD_NOTREQD) != 0;
        row.state = disabled ? L"Отключена" : L"Включена";
        row.password = optional ? L"Не обязателен" : L"Флаг не установлен";
        row.review = optional && !disabled;
        return row;
    }

    ScanResult CollectAdministrators()
    {
        ScanResult result;
        wchar_t computer[MAX_COMPUTERNAME_LENGTH + 1] = {};
        DWORD length = ARRAYSIZE(computer);
        if (!GetComputerNameW(computer, &length)) {
            result.error = ErrorCode(L"GetComputerName", GetLastError());
            return result;
        }
        alignas(DWORD) BYTE adminSid[SECURITY_MAX_SID_SIZE] = {};
        DWORD sidSize = sizeof(adminSid);
        if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adminSid, &sidSize)) {
            result.error = ErrorCode(L"CreateWellKnownSid", GetLastError());
            return result;
        }
        const Name group = ResolveSid(adminSid);
        if (group.account.empty()) {
            result.error = L"Не удалось найти имя локальной группы S-1-5-32-544.";
            return result;
        }

        DWORD_PTR resume = 0;
        for (;;) {
            LPBYTE raw = nullptr;
            DWORD count = 0, total = 0;
            const DWORD_PTR previous = resume;
            const auto status = NetLocalGroupGetMembers(nullptr, group.account.c_str(), 0,
                &raw, PageBytes, &count, &total, &resume);
            const NetBuffer data(raw);
            if (status != NERR_Success && status != ERROR_MORE_DATA) {
                result.error = ErrorCode(L"NetLocalGroupGetMembers", status);
                break;
            }
            if (count && !data) {
                result.error = L"Windows вернула пустой буфер списка.";
                break;
            }
            const auto* members = reinterpret_cast<const LOCALGROUP_MEMBERS_INFO_0*>(data.get());
            for (DWORD i = 0; i < count; ++i) {
                if (members[i].lgrmi0_sid && IsValidSid(members[i].lgrmi0_sid)) {
                    result.accounts.push_back(InspectMember(members[i].lgrmi0_sid, computer));
                }
                else {
                    Account invalid;
                    invalid.name = L"Участник с недоступным SID";
                    invalid.unknown = true;
                    result.accounts.push_back(std::move(invalid));
                }
            }
            if (status == NERR_Success) break;
            if (resume == previous || count == 0) {
                result.error = L"Windows не вернула следующую страницу списка.";
                break;
            }
        }
        std::stable_sort(result.accounts.begin(), result.accounts.end(), [](const Account& a, const Account& b) {
            const int priorityA = a.review ? 0 : (a.unknown ? 1 : 2);
            const int priorityB = b.review ? 0 : (b.unknown ? 1 : 2);
            if (priorityA != priorityB) return priorityA < priorityB;
            return a.name < b.name;
            });
        return result;
    }

    struct RemoteProduct {
        const wchar_t* name;
        const wchar_t* executables; // Pipe-delimited, lowercase executable names.
        const wchar_t* labels;      // Pipe-delimited, lowercase product labels.
    };

    const RemoteProduct RemoteProducts[] = {
        {L"AnyDesk", L"anydesk.exe", L"anydesk"},
        {L"RustDesk", L"rustdesk.exe", L"rustdesk"},
        {L"RuDesktop", L"rudesktop.exe|rudesktop-service.exe", L"rudesktop|ru desktop"},
        {L"Mesh Agent", L"meshagent.exe|meshagent64.exe|meshagent32.exe|meshagent-arm64.exe", L"mesh agent|meshagent"},
        {L"TeamViewer", L"teamviewer.exe|teamviewer_service.exe|teamviewerqs.exe|teamviewer_host.exe", L"teamviewer"},
        {L"Radmin", L"rserver3.exe|radmin.exe|radminviewer.exe", L"radmin server|radmin viewer|radmin remote control"},
        {L"UltraVNC", L"uvnc_service.exe|uvncserver.exe", L"ultravnc|uvnc_service"},
        {L"TightVNC", L"tvnserver.exe|tvnviewer.exe", L"tightvnc|tvnserver"},
        {L"RealVNC", L"vncserver.exe|vncserverui.exe|vncserver64.exe", L"realvnc"},
        {L"VNC (семейство)", L"winvnc.exe|winvnc4.exe|vncviewer.exe", L"vnc server|vnc viewer"},
        {L"Splashtop", L"srmanager.exe|srservice.exe|splashtop.exe|splashtopremote.exe", L"splashtop"},
        {L"ScreenConnect", L"screenconnect.clientservice.exe|screenconnect.windowsclient.exe", L"screenconnect|connectwise control"},
        {L"Remote Utilities", L"rutserv.exe|rfusclient.exe|rutview.exe", L"remote utilities"},
        {L"LiteManager", L"romserver.exe|romviewer.exe", L"litemanager"},
        {L"AeroAdmin", L"aeroadmin.exe", L"aeroadmin"},
        {L"Ammyy Admin", L"ammyy.exe|aa_v3.exe", L"ammyy admin"},
        {L"Supremo", L"supremo.exe|supremoservice.exe", L"supremo"},
        {L"DWService", L"dwagent.exe|dwagsvc.exe", L"dwagent|dwservice"},
        {L"Chrome Remote Desktop", L"remoting_host.exe", L"chrome remote desktop"},
        {L"HelpWire", L"helpwire.exe|helpwireoperator.exe|helpwireclient.exe", L"helpwire"},
        {L"HopToDesk", L"hoptodesk.exe", L"hoptodesk"},
        {L"Quick Assist", L"quickassist.exe", L"quick assist"},
    };

    constexpr size_t RemoteCount = sizeof(RemoteProducts) / sizeof(RemoteProducts[0]);

    struct RemoteEvidence {
        bool installed = false;
        bool running = false;
        bool service = false;
        bool startup = false;
        bool once = false;
        bool startupUnknown = false;
        std::vector<std::wstring> sources;

        bool Found() const { return installed || running || service || startup || once; }

        void Add(const std::wstring& source)
        {
            if (std::find(sources.begin(), sources.end(), source) == sources.end()) sources.push_back(source);
        }
    };

    struct RemoteResult {
        RemoteEvidence products[RemoteCount];
        std::vector<std::wstring> issues;
        bool installationComplete = true;
        bool processesComplete = true;
        bool servicesComplete = true;
        bool startupComplete = true;

        void Issue(const std::wstring& issue)
        {
            if (std::find(issues.begin(), issues.end(), issue) == issues.end()) issues.push_back(issue);
        }
    };

    std::wstring LowerAscii(std::wstring text)
    {
        for (auto& ch : text) {
            if (ch >= L'A' && ch <= L'Z') ch += L'a' - L'A';
        }
        return text;
    }

    bool HasAlias(const std::wstring& text, const wchar_t* aliases, bool label)
    {
        for (const wchar_t* start = aliases; *start;) {
            const wchar_t* end = start;
            while (*end && *end != L'|') ++end;
            const size_t length = end - start;
            if (text.compare(0, length, start, length) == 0 &&
                (text.size() == length || (label && std::wstring(L" ._(-").find(text[length]) != std::wstring::npos))) return true;
            start = *end ? end + 1 : end;
        }
        return false;
    }

    std::wstring ExecutableName(const std::wstring& command)
    {
        const size_t start = command.find_first_not_of(L" \t");
        if (start == std::wstring::npos) return {};
        std::wstring image = LowerAscii(command.substr(start));
        if (image.front() == L'"') {
            const size_t end = image.find(L'"', 1);
            if (end == std::wstring::npos) return {};
            image = image.substr(1, end - 1);
        }
        else {
            const bool absoluteOrExpandable = image.front() == L'\\' || image.front() == L'%'
                || (image.size() > 2 && image[1] == L':' && (image[2] == L'\\' || image[2] == L'/'));
            size_t executableEnd = std::wstring::npos;
            for (size_t end = image.find(L".exe"); end != std::wstring::npos; end = image.find(L".exe", end + 4)) {
                if (end + 4 == image.size() || image[end + 4] == L' ' || image[end + 4] == L'\t') {
                    executableEnd = end + 4;
                    break;
                }
            }
            if (executableEnd == std::wstring::npos) return {};
            image.resize(executableEnd);
            if (image.find(L'"') != std::wstring::npos || image.find(L':', 2) != std::wstring::npos
                || (!absoluteOrExpandable && image.find_first_of(L" \t") != std::wstring::npos)) return {};
        }
        if (image.size() < 4 || image.compare(image.size() - 4, 4, L".exe") != 0) return {};
        const size_t slash = image.find_last_of(L"\\/");
        return slash == std::wstring::npos ? image : image.substr(slash + 1);
    }

    int MatchRemote(const std::wstring& command, const std::wstring& label)
    {
        const auto exe = ExecutableName(command);
        const auto normalized = LowerAscii(label);
        // Prefer a product label over the generic VNC executable when both are available.
        for (size_t i = 0; i < RemoteCount; ++i) {
            if (HasAlias(normalized, RemoteProducts[i].labels, true)) return static_cast<int>(i);
        }
        for (size_t i = 0; i < RemoteCount; ++i) {
            if (HasAlias(exe, RemoteProducts[i].executables, false)) return static_cast<int>(i);
        }
        // A versioned portable release can have a suffix such as rustdesk-1.4.0-x86_64.exe.
        for (size_t i = 0; i < 2; ++i) {
            const std::wstring prefix = LowerAscii(RemoteProducts[i].name) + L"-";
            if (exe.size() > prefix.size() + 4 && exe.compare(0, prefix.size(), prefix) == 0
                && exe[prefix.size()] >= L'0' && exe[prefix.size()] <= L'9') return static_cast<int>(i);
        }
        return -1;
    }

    struct RegistryClose { void operator()(HKEY h) const noexcept { RegCloseKey(h); } };
    using RegistryKey = std::unique_ptr<std::remove_pointer<HKEY>::type, RegistryClose>;
    struct ServiceClose { void operator()(SC_HANDLE h) const noexcept { CloseServiceHandle(h); } };
    using ServiceHandle = std::unique_ptr<std::remove_pointer<SC_HANDLE>::type, ServiceClose>;
    struct SnapshotClose { void operator()(void* h) const noexcept { CloseHandle(h); } };

    bool KeyAbsent(LSTATUS status)
    {
        return status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND;
    }

    LSTATUS ReadRegistryText(HKEY key, const wchar_t* name, std::wstring& value)
    {
        DWORD type = 0, bytes = 0;
        auto status = RegQueryValueExW(key, name, nullptr, &type, nullptr, &bytes);
        if (status != ERROR_SUCCESS) return status;
        if (type != REG_SZ && type != REG_EXPAND_SZ) return ERROR_DATATYPE_MISMATCH;
        if (bytes > 65536 || bytes % sizeof(wchar_t) != 0) return ERROR_INVALID_DATA;
        std::vector<wchar_t> text(bytes / sizeof(wchar_t) + 1, L'\0');
        status = RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<LPBYTE>(text.data()), &bytes);
        if (status != ERROR_SUCCESS) return status;
        if (type != REG_SZ && type != REG_EXPAND_SZ) return ERROR_DATATYPE_MISMATCH;
        value = text.data();
        return ERROR_SUCCESS;
    }

    void RegistryIssue(RemoteResult& result, bool& complete, const std::wstring& source, DWORD status)
    {
        complete = false;
        result.Issue(source + L": код " + std::to_wstring(status));
    }

    void ScanUninstall(HKEY root, const std::wstring& prefix, REGSAM view, const std::wstring& scope, RemoteResult& result)
    {
        HKEY raw = nullptr;
        auto status = RegOpenKeyExW(root, (prefix + L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall").c_str(),
            0, KEY_READ | view, &raw);
        if (KeyAbsent(status)) return;
        if (status != ERROR_SUCCESS) { RegistryIssue(result, result.installationComplete, scope + L" / Uninstall", status); return; }
        const RegistryKey key(raw);
        for (DWORD i = 0;; ++i) {
            wchar_t childName[256]{};
            DWORD length = ARRAYSIZE(childName);
            status = RegEnumKeyExW(key.get(), i, childName, &length, nullptr, nullptr, nullptr, nullptr);
            if (status == ERROR_NO_MORE_ITEMS) break;
            if (status != ERROR_SUCCESS) { RegistryIssue(result, result.installationComplete, scope + L" / Uninstall", status); break; }
            HKEY childRaw = nullptr;
            status = RegOpenKeyExW(key.get(), childName, 0, KEY_QUERY_VALUE, &childRaw);
            if (KeyAbsent(status)) continue;
            if (status != ERROR_SUCCESS) { RegistryIssue(result, result.installationComplete, scope + L" / Uninstall", status); continue; }
            const RegistryKey child(childRaw);
            std::wstring label;
            status = ReadRegistryText(child.get(), L"DisplayName", label);
            if (KeyAbsent(status) || status == ERROR_DATATYPE_MISMATCH) continue;
            if (status != ERROR_SUCCESS) { RegistryIssue(result, result.installationComplete, scope + L" / Uninstall", status); continue; }
            const int index = MatchRemote(L"", label);
            if (index < 0) continue;
            auto& product = result.products[index];
            product.installed = true;
            product.Add(scope + L" / Uninstall: " + label);
        }
    }

    void ScanRun(HKEY root, const std::wstring& prefix, REGSAM view, const std::wstring& scope, bool once, RemoteResult& result)
    {
        const std::wstring path = prefix + L"Software\\Microsoft\\Windows\\CurrentVersion\\" + (once ? L"RunOnce" : L"Run");
        const std::wstring source = scope + (once ? L" / RunOnce" : L" / Run");
        HKEY raw = nullptr;
        auto status = RegOpenKeyExW(root, path.c_str(), 0, KEY_QUERY_VALUE | view, &raw);
        if (KeyAbsent(status)) return;
        if (status != ERROR_SUCCESS) { RegistryIssue(result, result.startupComplete, source, status); return; }
        const RegistryKey key(raw);
        DWORD maxName = 0;
        status = RegQueryInfoKeyW(key.get(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &maxName, nullptr, nullptr, nullptr);
        if (status != ERROR_SUCCESS) { RegistryIssue(result, result.startupComplete, source, status); return; }
        std::vector<wchar_t> valueName(maxName + 1);
        for (DWORD i = 0;; ++i) {
            DWORD length = static_cast<DWORD>(valueName.size());
            status = RegEnumValueW(key.get(), i, valueName.data(), &length, nullptr, nullptr, nullptr, nullptr);
            if (status == ERROR_NO_MORE_ITEMS) break;
            if (status != ERROR_SUCCESS) { RegistryIssue(result, result.startupComplete, source, status); break; }
            std::wstring command;
            status = ReadRegistryText(key.get(), valueName.data(), command);
            if (KeyAbsent(status) || status == ERROR_DATATYPE_MISMATCH) continue;
            if (status != ERROR_SUCCESS) { RegistryIssue(result, result.startupComplete, source, status); continue; }
            const int index = MatchRemote(command, L"");
            if (index < 0) continue;
            auto& product = result.products[index];
            if (once) product.once = true;
            else product.startup = true;
            product.Add(source + L": " + valueName.data() + L" (" + ExecutableName(command) + L")");
        }
    }

    void ScanRemoteRegistry(RemoteResult& result)
    {
        SYSTEM_INFO system{};
        GetNativeSystemInfo(&system);
        std::vector<REGSAM> views{ 0 };
        if (system.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 ||
            system.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64) views = { KEY_WOW64_64KEY, KEY_WOW64_32KEY };
        for (const REGSAM view : views) {
            const std::wstring scope = view == KEY_WOW64_32KEY ? L"Компьютер x86" : L"Компьютер";
            ScanUninstall(HKEY_LOCAL_MACHINE, L"", view, scope, result);
            ScanRun(HKEY_LOCAL_MACHINE, L"", view, scope, false, result);
            ScanRun(HKEY_LOCAL_MACHINE, L"", view, scope, true, result);
        }
        for (DWORD i = 0;; ++i) {
            wchar_t name[256]{};
            DWORD length = ARRAYSIZE(name);
            const auto status = RegEnumKeyExW(HKEY_USERS, i, name, &length, nullptr, nullptr, nullptr, nullptr);
            if (status == ERROR_NO_MORE_ITEMS) break;
            if (status != ERROR_SUCCESS) {
                RegistryIssue(result, result.installationComplete, L"Загруженные профили", status);
                result.startupComplete = false;
                break;
            }
            PSID sid = nullptr;
            if (!ConvertStringSidToSidW(name, &sid)) continue;
            LocalFree(sid);
            const std::wstring account(name);
            for (const REGSAM view : views) {
                ScanUninstall(HKEY_USERS, account + L"\\", view, account, result);
                ScanRun(HKEY_USERS, account + L"\\", view, account, false, result);
                ScanRun(HKEY_USERS, account + L"\\", view, account, true, result);
            }
        }
    }

    void ScanRemoteProcesses(RemoteResult& result)
    {
        HANDLE raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (raw == INVALID_HANDLE_VALUE) {
            RegistryIssue(result, result.processesComplete, L"Снимок процессов", GetLastError());
            return;
        }
        const std::unique_ptr<void, SnapshotClose> snapshot(raw);
        PROCESSENTRY32W entry{};
        entry.dwSize = sizeof(entry);
        if (!Process32FirstW(snapshot.get(), &entry)) {
            RegistryIssue(result, result.processesComplete, L"Список процессов", GetLastError());
            return;
        }
        do {
            const int index = MatchRemote(entry.szExeFile, L"");
            if (index < 0) continue;
            auto& product = result.products[index];
            product.running = true;
            product.Add(std::wstring(L"Процесс: ") + entry.szExeFile + L", PID " + std::to_wstring(entry.th32ProcessID));
        } while (Process32NextW(snapshot.get(), &entry));
        const auto status = GetLastError();
        if (status != ERROR_NO_MORE_FILES) RegistryIssue(result, result.processesComplete, L"Список процессов", status);
    }

    void ScanRemoteServices(RemoteResult& result)
    {
        const ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE));
        if (!manager) { RegistryIssue(result, result.servicesComplete, L"Диспетчер служб", GetLastError()); return; }
        DWORD resume = 0;
        std::vector<BYTE> buffer(256 * 1024);
        for (;;) {
            DWORD needed = 0, count = 0;
            const DWORD previous = resume;
            const BOOL okay = EnumServicesStatusExW(manager.get(), SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                buffer.data(), static_cast<DWORD>(buffer.size()), &needed, &count, &resume, nullptr);
            const DWORD status = okay ? ERROR_SUCCESS : GetLastError();
            if (!okay && status != ERROR_MORE_DATA) { RegistryIssue(result, result.servicesComplete, L"Перечень служб", status); break; }
            const auto* services = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buffer.data());
            for (DWORD i = 0; i < count; ++i) {
                const auto& item = services[i];
                int index = MatchRemote(L"", item.lpServiceName);
                if (index < 0) index = MatchRemote(L"", item.lpDisplayName);
                const ServiceHandle service(OpenServiceW(manager.get(), item.lpServiceName, SERVICE_QUERY_CONFIG));
                DWORD configBytes = 0;
                std::vector<BYTE> config;
                QUERY_SERVICE_CONFIGW* settings = nullptr;
                // Windows reports the required buffer size via ERROR_INSUFFICIENT_BUFFER.
                if (service &&
                    !QueryServiceConfigW(service.get(), nullptr, 0, &configBytes) &&
                    GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
                    configBytes >= sizeof(QUERY_SERVICE_CONFIGW)) {
                    config.resize(configBytes);
                    auto* candidate = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(config.data());
                    DWORD neededAgain = 0;
                    if (QueryServiceConfigW(service.get(), candidate, configBytes, &neededAgain)) {
                        settings = candidate;
                    }
                }
                if (!settings) {
                    if (index >= 0) result.products[index].startupUnknown = true;
                    else result.servicesComplete = false;
                }
                if (index < 0 && settings && settings->lpBinaryPathName) index = MatchRemote(settings->lpBinaryPathName, L"");
                if (index < 0) continue;
                auto& product = result.products[index];
                product.service = true;
                product.running = product.running || item.ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING;
                if (settings) product.startup = product.startup || settings->dwStartType == SERVICE_AUTO_START;
                const wchar_t* mode = L"тип запуска недоступен";
                if (settings) {
                    switch (settings->dwStartType) {
                    case SERVICE_AUTO_START: mode = L"авто"; break;
                    case SERVICE_DEMAND_START: mode = L"по запросу"; break;
                    case SERVICE_DISABLED: mode = L"отключена"; break;
                    default: mode = L"иной системный тип запуска"; break;
                    }
                }
                product.Add(std::wstring(L"Служба: ") + item.lpServiceName + L" (" + mode + L")");
            }
            if (okay) break;
            if (resume == previous || count == 0) {
                RegistryIssue(result, result.servicesComplete, L"Перечень служб (нет следующей страницы)", status);
                break;
            }
        }
        if (!result.servicesComplete) result.Issue(L"Часть служб или их конфигураций недоступна.");
    }

    enum class ResourceKind {
        FolderShare,
        PrinterShare,
        SystemShare,
        ConnectedDisk,
        RememberedDisk,
        PrinterConnection,
        LocalNetworkPrinter
    };

    struct NetworkResource {
        ResourceKind kind;
        std::wstring name;
        std::wstring target;
        std::wstring status;
        std::wstring details;
        bool review = false;
    };

    struct NetworkResult {
        std::vector<NetworkResource> resources;
        std::vector<std::wstring> issues;
        std::wstring user;

        void Issue(const wchar_t* operation, DWORD code)
        {
            const auto issue = ErrorCode(operation, code);
            if (std::find(issues.begin(), issues.end(), issue) == issues.end()) issues.push_back(issue);
        }
    };

    bool SameName(const std::wstring& left, const std::wstring& right)
    {
        return CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) == CSTR_EQUAL;
    }

    bool StandardSystemShare(const std::wstring& name)
    {
        return SameName(name, L"ADMIN$") || SameName(name, L"IPC$") || SameName(name, L"PRINT$")
            || (name.size() == 2 && name[1] == L'$' &&
                ((name[0] >= L'A' && name[0] <= L'Z') || (name[0] >= L'a' && name[0] <= L'z')));
    }

    bool IsNetworkPrinterPort(const std::wstring& port)
    {
        const auto value = LowerAscii(port);
        if (value.compare(0, 4, L"wsd-") == 0 || value.compare(0, 3, L"ip_") == 0 ||
            value.compare(0, 4, L"lpr_") == 0 || value.compare(0, 2, L"\\\\") == 0) return true;
        IN_ADDR ipv4{};
        IN6_ADDR ipv6{};
        return InetPtonW(AF_INET, port.c_str(), &ipv4) == 1 || InetPtonW(AF_INET6, port.c_str(), &ipv6) == 1;
    }

    bool IsBroadTrustee(PSID sid)
    {
        return IsWellKnownSid(sid, WinWorldSid) || IsWellKnownSid(sid, WinAuthenticatedUserSid) ||
            IsWellKnownSid(sid, WinBuiltinUsersSid) || IsWellKnownSid(sid, WinAnonymousSid);
    }

    void DescribeShareAcl(NetworkResource& row, PSECURITY_DESCRIPTOR descriptor, bool disk)
    {
        if (!descriptor || !IsValidSecurityDescriptor(descriptor)) {
            row.status = L"ACL недоступен";
            row.details += L"\r\nРазрешения общего ресурса получить не удалось.";
            return;
        }
        PACL acl = nullptr;
        BOOL present = FALSE, defaulted = FALSE;
        if (!GetSecurityDescriptorDacl(descriptor, &present, &acl, &defaulted)) {
            row.status = L"ACL недоступен";
            row.details += L"\r\nРазрешения общего ресурса прочитать не удалось.";
            return;
        }
        if (!present || !acl) {
            row.review = disk;
            row.status = L"Нет ограничений в DACL";
            row.details += L"\r\nВ дескрипторе общего ресурса нет ограничивающей DACL. Права NTFS проверяются отдельно.";
            return;
        }

        constexpr DWORD writeMask = GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA |
            FILE_APPEND_DATA | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER;
        for (DWORD i = 0; disk && i < acl->AceCount; ++i) {
            void* rawAce = nullptr;
            if (!GetAce(acl, i, &rawAce)) continue;
            const auto* header = static_cast<const ACE_HEADER*>(rawAce);
            if (header->AceType != ACCESS_ALLOWED_ACE_TYPE || (header->AceFlags & INHERIT_ONLY_ACE)) continue;
            const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(rawAce);
            const auto sid = const_cast<DWORD*>(&ace->SidStart);
            if ((ace->Mask & writeMask) && IsBroadTrustee(sid)) {
                row.review = true;
                row.status = L"Проверить: широкая запись";
                row.details += L"\r\nРазрешающая запись общего ресурса даёт широкой группе права записи, удаления или изменения разрешений. Это отдельная запись ACL. Итоговый доступ зависит и от других записей, и от NTFS.";
                break;
            }
        }
        if (row.status.empty()) row.status = L"ACL получен";
        LPWSTR raw = nullptr;
        if (ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &raw, nullptr)) {
            const std::unique_ptr<wchar_t, decltype(&LocalFree)> sddl(raw, &LocalFree);
            row.details += std::wstring(L"\r\n\r\nРазрешения общего ресурса (SDDL)\r\n") + sddl.get();
        }
        else {
            row.details += L"\r\nНе удалось представить разрешения в формате SDDL.";
        }
    }

    void AddShare(NetworkResult& result, const wchar_t* name, DWORD flags, const wchar_t* path,
        PSECURITY_DESCRIPTOR descriptor)
    {
        if (!name || !*name) return;
        // The low byte contains the share type; higher bits carry attributes.
        constexpr DWORD ShareTypeMask = 0xff;
        const DWORD kind = flags & ShareTypeMask;
        if (kind != STYPE_DISKTREE && kind != STYPE_PRINTQ && kind != STYPE_IPC) return;

        const std::wstring shareName(name);
        const bool system = (flags & STYPE_SPECIAL) && StandardSystemShare(shareName);
        const bool printer = kind == STYPE_PRINTQ;
        if (!system && !printer && kind != STYPE_DISKTREE) return;
        NetworkResource row{};
        row.kind = system ? ResourceKind::SystemShare : (printer ? ResourceKind::PrinterShare : ResourceKind::FolderShare);
        row.name = shareName;
        row.target = path && *path ? path : L"—";
        row.details = L"Опубликовано этим ПК через SMB. Имя ресурса: " + shareName + L"\r\nПуть: " + row.target;
        if (system) {
            row.status = L"Служебный";
            row.details += L"\r\nСтандартный административный или служебный ресурс Windows.";
        }
        else {
            if (shareName.back() == L'$') row.details += L"\r\nИмя оканчивается на $, ресурс скрыт в обычном обзоре сети.";
            DescribeShareAcl(row, descriptor, !printer);
        }
        result.resources.push_back(std::move(row));
    }

    DWORD ReadShares(NetworkResult& result, DWORD level)
    {
        DWORD resume = 0;
        for (;;) {
            LPBYTE raw = nullptr;
            DWORD read = 0, total = 0;
            const DWORD previous = resume;
            const auto status = NetShareEnum(nullptr, level, &raw, 64 * 1024, &read, &total, &resume);
            const NetBuffer data(raw);
            if (status != NERR_Success && status != ERROR_MORE_DATA) return status;
            if (read && !data) return ERROR_INVALID_DATA;

            if (level == 502) {
                const auto* shares = reinterpret_cast<const SHARE_INFO_502*>(data.get());
                for (DWORD i = 0; i < read; ++i) {
                    AddShare(result, shares[i].shi502_netname, shares[i].shi502_type,
                        shares[i].shi502_path, shares[i].shi502_security_descriptor);
                }
            }
            else {
                const auto* shares = reinterpret_cast<const SHARE_INFO_1*>(data.get());
                for (DWORD i = 0; i < read; ++i) AddShare(result, shares[i].shi1_netname, shares[i].shi1_type, nullptr, nullptr);
            }
            if (status == NERR_Success) return ERROR_SUCCESS;
            if (resume == previous || read == 0) return ERROR_MORE_DATA;
        }
    }

    void ScanShares(NetworkResult& result)
    {
        const DWORD status = ReadShares(result, 502);
        if (status == ERROR_SUCCESS) return;

        result.Issue(L"Общий доступ: подробности NetShareEnum", status);
        if (status == ERROR_ACCESS_DENIED && result.resources.empty()) {
            const DWORD fallback = ReadShares(result, 1);
            if (fallback != ERROR_SUCCESS) result.Issue(L"Общий доступ: базовый список NetShareEnum", fallback);
        }
    }

    struct NetworkEnumClose { void operator()(void* h) const noexcept { WNetCloseEnum(h); } };

    void ScanNetworkDisks(NetworkResult& result, DWORD scope)
    {
        const wchar_t* operation = scope == RESOURCE_CONNECTED ? L"Подключённые ресурсы" : L"Сохранённые сетевые диски";
        HANDLE raw = nullptr;
        const auto opened = WNetOpenEnumW(scope, RESOURCETYPE_DISK, 0, nullptr, &raw);
        if (opened != NO_ERROR) { result.Issue(operation, opened); return; }
        const std::unique_ptr<void, NetworkEnumClose> handle(raw);
        std::vector<BYTE> buffer(16 * 1024);
        for (;;) {
            DWORD count = MAXDWORD;
            DWORD size = static_cast<DWORD>(buffer.size());
            const auto status = WNetEnumResourceW(handle.get(), &count, buffer.data(), &size);
            if (status == ERROR_NO_MORE_ITEMS) break;
            if (status == ERROR_MORE_DATA && size > buffer.size() && size <= 1024 * 1024) {
                buffer.resize(size);
                continue;
            }
            if (status != NO_ERROR || count == 0) {
                result.Issue(operation, status != NO_ERROR ? status : ERROR_INVALID_DATA);
                break;
            }

            const auto* resources = reinterpret_cast<const NETRESOURCEW*>(buffer.data());
            for (DWORD i = 0; i < count; ++i) {
                const auto& item = resources[i];
                if (!item.lpRemoteName || !*item.lpRemoteName) continue;
                const std::wstring local = item.lpLocalName ? item.lpLocalName : L"";
                const std::wstring target = item.lpRemoteName;
                const std::wstring name = local.empty() ? target : local;
                const bool exists = std::any_of(result.resources.begin(), result.resources.end(), [&](const NetworkResource& row) {
                    return (row.kind == ResourceKind::ConnectedDisk || row.kind == ResourceKind::RememberedDisk)
                        && SameName(row.name, name) && SameName(row.target, target);
                    });
                if (exists) continue;
                const bool connected = scope == RESOURCE_CONNECTED;
                NetworkResource row{};
                row.kind = connected ? ResourceKind::ConnectedDisk : ResourceKind::RememberedDisk;
                row.name = name;
                row.target = target;
                row.status = connected ? L"Подключено в сеансе" : L"Сохранено в профиле";
                row.details = std::wstring(operation) + L"\r\nУдалённый путь: " + target +
                    L"\r\nДоступность сервера и папки не проверялась.";
                result.resources.push_back(std::move(row));
            }
        }
    }

    void ScanPrinters(NetworkResult& result, DWORD flags, DWORD level)
    {
        const wchar_t* operation = level == 4 ? L"Подключения к принтерам" : L"Локальные очереди печати";
        DWORD bytes = 0, count = 0;
        const BOOL empty = EnumPrintersW(flags, nullptr, level, nullptr, 0, &bytes, &count);
        if (empty) return;
        const DWORD lastError = GetLastError();
        if (lastError != ERROR_INSUFFICIENT_BUFFER || bytes == 0) { result.Issue(operation, lastError); return; }
        std::vector<BYTE> buffer(bytes);
        if (!EnumPrintersW(flags, nullptr, level, buffer.data(), static_cast<DWORD>(buffer.size()), &bytes, &count)) {
            result.Issue(operation, GetLastError());
            return;
        }

        if (level == 4) {
            const auto* printers = reinterpret_cast<const PRINTER_INFO_4W*>(buffer.data());
            for (DWORD i = 0; i < count; ++i) {
                if (!printers[i].pPrinterName || !*printers[i].pPrinterName) continue;
                const std::wstring name = printers[i].pPrinterName;
                const std::wstring server = printers[i].pServerName ? printers[i].pServerName : L"—";
                result.resources.push_back({ ResourceKind::PrinterConnection, name, server, L"Подключение Windows",
                    L"Принтер, подключённый в текущем сеансе.\r\nСервер: " + server });
            }
            return;
        }

        const auto* printers = reinterpret_cast<const PRINTER_INFO_5W*>(buffer.data());
        for (DWORD i = 0; i < count; ++i) {
            if (!printers[i].pPrinterName || !printers[i].pPortName) continue;
            const std::wstring ports = printers[i].pPortName;
            bool network = false;
            size_t start = 0;
            while (start < ports.size()) {
                const auto end = ports.find(L',', start);
                if (IsNetworkPrinterPort(ports.substr(start, end == std::wstring::npos ? end : end - start))) {
                    network = true;
                    break;
                }
                if (end == std::wstring::npos) break;
                start = end + 1;
            }
            if (!network) continue;
            const std::wstring name = printers[i].pPrinterName;
            const bool duplicate = std::any_of(result.resources.begin(), result.resources.end(), [&](const NetworkResource& row) {
                return row.kind == ResourceKind::PrinterConnection && SameName(row.name, name);
                });
            if (!duplicate) result.resources.push_back({ ResourceKind::LocalNetworkPrinter, name, ports,
                L"По имени порта", L"Локальная очередь с вероятным сетевым портом.\r\nПорт: " + ports +
                L"\r\nОпределено по имени порта (TCP/IP, WSD, LPR или UNC). Устройство не опрашивалось." });
        }
    }

    NetworkResult CollectNetworkResources()
    {
        NetworkResult result;
        wchar_t user[257]{};
        DWORD length = ARRAYSIZE(user);
        if (GetUserNameW(user, &length)) result.user = user;
        else result.user = L"не определён";
        ScanShares(result);
        ScanNetworkDisks(result, RESOURCE_CONNECTED);
        ScanNetworkDisks(result, RESOURCE_REMEMBERED);
        ScanPrinters(result, PRINTER_ENUM_CONNECTIONS, 4);
        ScanPrinters(result, PRINTER_ENUM_LOCAL, 5);
        std::stable_sort(result.resources.begin(), result.resources.end(), [](const NetworkResource& a, const NetworkResource& b) {
            if (a.kind != b.kind) return a.kind < b.kind;
            if (a.review != b.review) return a.review;
            return a.name < b.name;
            });
        return result;
    }

    // Read-only findings. Info is not a verdict that the software is safe.
    enum class AuditRisk { Info, Okay, Unknown, Review, Critical };
    enum class SoftwareView { Matches, Inventory, Issues };

    bool VisibleSoftwareRisk(AuditRisk risk, SoftwareView view)
    {
        switch (view) {
        case SoftwareView::Matches: return risk == AuditRisk::Review || risk == AuditRisk::Critical;
        case SoftwareView::Inventory: return risk != AuditRisk::Unknown;
        case SoftwareView::Issues: return risk == AuditRisk::Unknown;
        }
        return false;
    }
    struct Finding {
        AuditRisk risk;
        std::wstring name, value, extra, source, details;
    };
    using Findings = std::vector<Finding>;

    bool VisibleSoftwareFinding(const Finding& row, SoftwareView view)
    {
        return VisibleSoftwareRisk(row.risk, view) &&
            (view != SoftwareView::Inventory || row.source.find(L" / Uninstall") != std::wstring::npos);
    }

    const wchar_t* RiskLabel(AuditRisk risk)
    {
        switch (risk) {
        case AuditRisk::Critical: return L"Критично";
        case AuditRisk::Review: return L"Проверить";
        case AuditRisk::Unknown: return L"Нет данных";
        case AuditRisk::Okay: return L"ОК";
        default: return L"Информация";
        }
    }

    void AddFinding(Findings& rows, AuditRisk risk, std::wstring name, std::wstring value,
        std::wstring extra, std::wstring source, std::wstring details)
    {
        rows.push_back({ risk, std::move(name), std::move(value), std::move(extra),
            std::move(source), std::move(details) });
    }

    void SortFindings(Findings& rows)
    {
        std::stable_sort(rows.begin(), rows.end(), [](const Finding& a, const Finding& b) {
            return a.risk > b.risk;
            });
    }

    template<class T> struct ComRelease { void operator()(T* ptr) const noexcept { ptr->Release(); } };
    template<class T> using ComPtr = std::unique_ptr<T, ComRelease<T>>;
    struct BstrFree { void operator()(wchar_t* p) const noexcept { SysFreeString(p); } };
    using Bstr = std::unique_ptr<wchar_t, BstrFree>;
    struct VariantValue {
        VARIANT data;
        VariantValue() { VariantInit(&data); }
        ~VariantValue() { VariantClear(&data); }
        VariantValue(const VariantValue&) = delete;
        VariantValue& operator=(const VariantValue&) = delete;
    };
    struct ComSession {
        HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        ~ComSession() { if (SUCCEEDED(hr)) CoUninitialize(); }
    };

    std::wstring HResultText(HRESULT hr)
    {
        wchar_t buf[16]{};
        swprintf_s(buf, ARRAYSIZE(buf), L"0x%08lX", static_cast<unsigned long>(hr));
        return buf;
    }

    HRESULT ConnectWmi(const wchar_t* path, ComPtr<IWbemServices>& services)
    {
        IWbemLocator* rawLocator = nullptr;
        HRESULT hr = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
            IID_IWbemLocator, reinterpret_cast<void**>(&rawLocator));
        ComPtr<IWbemLocator> locator(rawLocator);
        if (FAILED(hr)) return hr;
        const Bstr name(SysAllocString(path));
        if (!name) return E_OUTOFMEMORY;
        IWbemServices* rawServices = nullptr;
        hr = locator->ConnectServer(name.get(), nullptr, nullptr, nullptr, WBEM_FLAG_CONNECT_USE_MAX_WAIT,
            nullptr, nullptr, &rawServices);
        services.reset(rawServices);
        if (FAILED(hr)) return hr;
        return CoSetProxyBlanket(services.get(), RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
            RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    }

    template<class Callback>
    HRESULT QueryWmi(IWbemServices* services, const wchar_t* query, Callback callback, unsigned limit = 1000)
    {
        const Bstr language(SysAllocString(L"WQL")), statement(SysAllocString(query));
        if (!language || !statement) return E_OUTOFMEMORY;
        IEnumWbemClassObject* rawEnum = nullptr;
        HRESULT hr = services->ExecQuery(language.get(), statement.get(),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &rawEnum);
        const ComPtr<IEnumWbemClassObject> enumerator(rawEnum);
        if (FAILED(hr)) return hr;
        for (unsigned i = 0; i < limit; ++i) {
            IWbemClassObject* raw = nullptr;
            ULONG count = 0;
            hr = enumerator->Next(6000, 1, &raw, &count);
            const ComPtr<IWbemClassObject> item(raw);
            if (FAILED(hr)) return hr;
            if (!count) return hr == WBEM_S_FALSE ? S_OK : HRESULT_FROM_WIN32(ERROR_TIMEOUT);
            callback(item.get());
        }
        return HRESULT_FROM_WIN32(ERROR_MORE_DATA);
    }

    std::wstring WmiText(IWbemClassObject* obj, const wchar_t* key)
    {
        VariantValue v;
        if (FAILED(obj->Get(key, 0, &v.data, nullptr, nullptr))) return {};
        if (v.data.vt == VT_BSTR && v.data.bstrVal) return v.data.bstrVal;
        if (v.data.vt == VT_UI4) return std::to_wstring(v.data.ulVal);
        if (v.data.vt == VT_I4) return std::to_wstring(static_cast<ULONG>(v.data.lVal));
        if (v.data.vt == VT_UI2) return std::to_wstring(v.data.uiVal);
        if (v.data.vt == VT_UI1) return std::to_wstring(v.data.bVal);
        return {};
    }

    // 1 true, 0 false, -1 unavailable.
    int WmiBool(IWbemClassObject* obj, const wchar_t* key)
    {
        VariantValue v;
        if (FAILED(obj->Get(key, 0, &v.data, nullptr, nullptr)) || v.data.vt != VT_BOOL) return -1;
        return v.data.boolVal == VARIANT_FALSE ? 0 : 1;
    }
    std::wstring BoolText(int value) { return value < 0 ? L"Нет данных" : value ? L"Да" : L"Нет"; }
    std::wstring OrUnknown(const std::wstring& s) { return s.empty() ? L"Нет данных" : s; }

    std::wstring WmiDate(IWbemClassObject* obj, const wchar_t* key)
    {
        const auto s = WmiText(obj, key);
        if (s.size() < 14 || s.substr(0, 4) == L"0000" ||
            s.substr(0, 14).find_first_not_of(L"0123456789") != std::wstring::npos) return L"Нет данных";
        // DMTF timestamp includes its UTC offset; display it rather than assuming UTC.
        std::wstring value = s.substr(6, 2) + L"." + s.substr(4, 2) + L"." + s.substr(0, 4)
            + L" " + s.substr(8, 2) + L":" + s.substr(10, 2);
        if (s.size() >= 25 && (s[21] == L'+' || s[21] == L'-') &&
            s.substr(22, 3).find_first_not_of(L"0123456789") == std::wstring::npos)
            value += L" (UTC " + s.substr(21, 4) + L" мин.)";
        return value;
    }

    bool ScanRegisteredProducts(Findings& rows, bool& healthyProduct)
    {
#if defined(_MSC_VER)
        // This COM class is absent on Windows 7; no Win8-only DLL import is needed.
        IWSCProductList* raw = nullptr;
        HRESULT hr = CoCreateInstance(__uuidof(WSCProductList), nullptr, CLSCTX_INPROC_SERVER,
            __uuidof(IWSCProductList), reinterpret_cast<void**>(&raw));
        const ComPtr<IWSCProductList> list(raw);
        if (FAILED(hr) || !list) return false;
        if (FAILED(list->Initialize(WSC_SECURITY_PROVIDER_ANTIVIRUS))) return false;
        LONG count = 0;
        if (FAILED(list->get_Count(&count)) || count < 0) return false;
        if (!count) AddFinding(rows, AuditRisk::Review, L"Зарегистрированные антивирусы", L"Не найдено", L"—",
            L"Центр безопасности", L"Проверьте наличие антивируса. Средства, не зарегистрированные в Центре безопасности, здесь не видны.");
        for (LONG i = 0; i < count; ++i) {
            IWscProduct* item = nullptr;
            hr = list->get_Item(i, &item);
            const ComPtr<IWscProduct> product(item);
            if (FAILED(hr) || !product) {
                AddFinding(rows, AuditRisk::Unknown, L"Антивирус", L"Не удалось прочитать", L"—", L"Центр безопасности", HResultText(hr));
                continue;
            }
            BSTR rawName = nullptr;
            hr = product->get_ProductName(&rawName);
            const Bstr name(rawName);
            const std::wstring label = SUCCEEDED(hr) && name ? name.get() : L"Название недоступно";
            WSC_SECURITY_PRODUCT_STATE state{};
            WSC_SECURITY_SIGNATURE_STATUS signatures{};
            const bool haveState = SUCCEEDED(product->get_ProductState(&state));
            const bool haveSignatures = SUCCEEDED(product->get_SignatureStatus(&signatures));
            const bool on = haveState && state == WSC_SECURITY_PRODUCT_STATE_ON;
            const bool fresh = haveSignatures && signatures == WSC_SECURITY_PRODUCT_UP_TO_DATE;
            healthyProduct = healthyProduct || (on && fresh);
            std::wstring status = L"Нет данных";
            if (haveState) {
                switch (state) {
                case WSC_SECURITY_PRODUCT_STATE_ON: status = L"Включён"; break;
                case WSC_SECURITY_PRODUCT_STATE_OFF: status = L"Выключен"; break;
                case WSC_SECURITY_PRODUCT_STATE_SNOOZED: status = L"Приостановлен"; break;
                case WSC_SECURITY_PRODUCT_STATE_EXPIRED: status = L"Истёк срок"; break;
                default: break;
                }
            }
            std::wstring bases = !haveSignatures ? L"Нет данных" :
                fresh ? L"Базы актуальны" : L"Базы устарели";
            // An inactive secondary AV is not necessarily a problem.
            AuditRisk risk = label == L"Название недоступно" || !haveState ? AuditRisk::Unknown : !on ? AuditRisk::Info :
                !haveSignatures ? AuditRisk::Unknown : fresh ? AuditRisk::Okay : AuditRisk::Review;
            AddFinding(rows, risk, label, status, bases, L"Центр безопасности",
                L"Сведения, предоставленные антивирусом Windows. Выключенный дополнительный антивирус может быть штатным. "
                L"Общее состояние защиты указано отдельно. Внутренние журналы продукта не читаются.");
        }
        return true;
#else
        (void)rows; (void)healthyProduct;
        return false;
#endif
    }

    void ScanRegisteredFallback(Findings& rows)
    {
        ComPtr<IWbemServices> services;
        auto hr = ConnectWmi(L"ROOT\\SecurityCenter2", services);
        unsigned count = 0;
        if (SUCCEEDED(hr)) hr = QueryWmi(services.get(), L"SELECT displayName FROM AntiVirusProduct",
            [&](IWbemClassObject* obj) {
                ++count;
                AddFinding(rows, AuditRisk::Info, OrUnknown(WmiText(obj, L"displayName")), L"Зарегистрирован",
                    L"Индивидуальный статус не прочитан", L"SecurityCenter2",
                    L"Режим совместимости. Общее состояние смотрите в строке Центра безопасности. "
                    L"Недокументированное поле productState не используется.");
            });
        if (FAILED(hr)) AddFinding(rows, AuditRisk::Unknown, L"Список антивирусов", L"Недоступен", L"—",
            L"SecurityCenter2", HResultText(hr));
        else if (!count) AddFinding(rows, AuditRisk::Review, L"Зарегистрированные антивирусы", L"Не найдено", L"—",
            L"SecurityCenter2", L"Нельзя исключить наличие незарегистрированных средств защиты.");
    }

    void ScanDefenderPreferences(IWbemServices* services, Findings& rows, bool activeDefender)
    {
        const auto source = L"Defender / MSFT_MpPreference";
        unsigned count = 0;
        const auto hr = QueryWmi(services, L"SELECT * FROM MSFT_MpPreference", [&](IWbemClassObject* obj) {
            ++count;
            const wchar_t* keys[] = { L"ExclusionPath", L"ExclusionProcess", L"ExclusionExtension" };
            const wchar_t* labels[] = { L"Исключения — файлы и папки", L"Исключения — процессы", L"Исключения — расширения" };
            for (size_t i = 0; i < ARRAYSIZE(keys); ++i) {
                VariantValue v;
                const auto status = obj->Get(keys[i], 0, &v.data, nullptr, nullptr);
                std::wstring label = labels[i];
                if (FAILED(status) || v.data.vt == VT_NULL || v.data.vt == VT_EMPTY) {
                    AddFinding(rows, AuditRisk::Unknown, label, L"Нет данных", L"—", source,
                        L"Провайдер не вернул список; это не подтверждает отсутствие исключений. " + HResultText(status));
                    continue;
                }
                LONG lower = 0, upper = -1;
                if (v.data.vt != (VT_ARRAY | VT_BSTR) || !v.data.parray || SafeArrayGetDim(v.data.parray) != 1 ||
                    FAILED(SafeArrayGetLBound(v.data.parray, 1, &lower)) || FAILED(SafeArrayGetUBound(v.data.parray, 1, &upper))) {
                    AddFinding(rows, AuditRisk::Unknown, label, L"Недоступно", L"—", source, L"Не удалось прочитать формат списка.");
                    continue;
                }
                const auto size = upper >= lower ? static_cast<unsigned long long>(static_cast<long long>(upper) - lower + 1) : 0;
                std::wstring details = L"Исключения, доступные текущему пользователю через WMI. Список может быть неполным из-за политик Windows.\r\n";
                bool incomplete = false;
                for (unsigned long long pos = 0; pos < size && pos < 100; ++pos) {
                    LONG index = static_cast<LONG>(static_cast<long long>(lower) + static_cast<long long>(pos));
                    BSTR text = nullptr;
                    const auto r = SafeArrayGetElement(v.data.parray, &index, &text);
                    const Bstr item(text);
                    if (FAILED(r)) { incomplete = true; continue; }
                    if (item) details += std::wstring(item.get()) + L"\r\n";
                }
                if (size > 100) details += L"… показаны первые 100 записей.\r\n";
                if (incomplete) details += L"Часть записей не прочитана.";
                AddFinding(rows, size ? (activeDefender ? AuditRisk::Review : AuditRisk::Info) :
                    incomplete ? AuditRisk::Unknown : AuditRisk::Info, label, L"Записей: " + std::to_wstring(size),
                    incomplete ? L"Список неполный" : L"Доступные записи", source, details);
            }
            const auto pua = WmiText(obj, L"PUAProtection");
            const auto puaState = pua == L"0" ? L"Отключена" : pua == L"1" ? L"Блокировка" :
                pua == L"2" ? L"Только аудит" : L"Нет данных";
            AddFinding(rows, activeDefender && (pua == L"0" || pua == L"2") ? AuditRisk::Review :
                activeDefender && pua == L"1" ? AuditRisk::Okay : AuditRisk::Info,
                L"Defender — PUA-защита", puaState, L"—", source,
                L"Политика обработки потенциально нежелательного ПО. Если Defender не основной антивирус, проверяйте политику основного продукта.");
            });
        if (FAILED(hr) || !count) AddFinding(rows, AuditRisk::Unknown, L"Настройки Defender", L"Недоступны", L"—", source,
            FAILED(hr) ? HResultText(hr) : L"Провайдер не вернул экземпляр.");
    }

    void ScanDefenderWmi(Findings& rows, bool healthyAV)
    {
        ComPtr<IWbemServices> services;
        auto hr = ConnectWmi(L"ROOT\\Microsoft\\Windows\\Defender", services);
        const auto source = L"Microsoft Defender / WMI";
        if (FAILED(hr)) {
            AddFinding(rows, healthyAV ? AuditRisk::Info : AuditRisk::Unknown, L"Подробности Defender", L"Недоступны", L"—", source,
                L"Модуль может отсутствовать (особенно Windows 7), быть отключён или недоступен. " + HResultText(hr));
            return;
        }
        unsigned count = 0;
        bool activeDefender = false;
        hr = QueryWmi(services.get(), L"SELECT * FROM MSFT_MpComputerStatus",
            [&](IWbemClassObject* obj) {
                ++count;
                const auto mode = WmiText(obj, L"AMRunningMode");
                const int enabled = WmiBool(obj, L"AntivirusEnabled");
                const int realtime = WmiBool(obj, L"RealTimeProtectionEnabled");
                const auto version = WmiText(obj, L"AMProductVersion");
                const bool active = SameName(mode, L"Normal") || (mode.empty() && enabled == 1 && realtime == 1);
                activeDefender = activeDefender || active;
                auto risk = enabled < 0 || realtime < 0 ? AuditRisk::Unknown :
                    (enabled == 1 && realtime == 1) ? AuditRisk::Okay :
                    (active ? AuditRisk::Review : AuditRisk::Info);
                AddFinding(rows, risk, L"Defender — защита", L"Антивирус: " + BoolText(enabled) + L"; в реальном времени: " + BoolText(realtime),
                    OrUnknown(mode), source, L"Версия: " + OrUnknown(version) + L"\r\nРежим: " + OrUnknown(mode) +
                    L"\r\nОтключение Defender может быть штатным при использовании другого антивируса.");
                const auto age = WmiText(obj, L"AntivirusSignatureAge");
                const auto sig = WmiText(obj, L"AntivirusSignatureVersion");
                const auto updated = WmiDate(obj, L"AntivirusSignatureLastUpdated");
                const int old = WmiBool(obj, L"DefenderSignaturesOutOfDate");
                AddFinding(rows, active && old == 1 ? AuditRisk::Review :
                    active && old == 0 ? AuditRisk::Okay : AuditRisk::Info, L"Defender — базы",
                    updated, OrUnknown(sig), source, L"Возраст баз (дней, по провайдеру): " + OrUnknown(age) +
                    L"\r\nБазы устарели: " + BoolText(old));
                AddFinding(rows, AuditRisk::Info, L"Defender — последнее сканирование", L"Быстрое: " + WmiDate(obj, L"QuickScanEndTime"),
                    L"Полное: " + WmiDate(obj, L"FullScanEndTime"), source,
                    L"Даты завершения, если доступны. Отсутствие даты не доказывает отсутствие всех сканирований.");
            });
        if (FAILED(hr) || !count) AddFinding(rows, healthyAV ? AuditRisk::Info : AuditRisk::Unknown,
            L"Подробности Defender", L"Нет данных", L"—", source, FAILED(hr) ? HResultText(hr) : L"Провайдер не вернул экземпляр.");
        ScanDefenderPreferences(services.get(), rows, activeDefender);
        unsigned threatCount = 0, activeCount = 0;
        bool unknownThreat = false;
        hr = QueryWmi(services.get(), L"SELECT * FROM MSFT_MpThreat", [&](IWbemClassObject* obj) {
            const auto name = OrUnknown(WmiText(obj, L"ThreatName"));
            const int active = WmiBool(obj, L"IsActive");
            ++threatCount;
            if (active == 1) ++activeCount;
            if (active < 0) unknownThreat = true;
            if (active != 0) AddFinding(rows, active == 1 ? AuditRisk::Critical : AuditRisk::Unknown,
                name, active == 1 ? L"Defender сообщает об активной угрозе" : L"Активность неизвестна",
                L"ID: " + OrUnknown(WmiText(obj, L"ThreatID")), source, L"Запись MSFT_MpThreat. Проверьте защиту и выполните реагирование по регламенту.");
            });
        if (FAILED(hr) || unknownThreat) AddFinding(rows, AuditRisk::Unknown, L"Активные угрозы Defender", L"Проверка неполная",
            L"Найдено активных: " + std::to_wstring(activeCount), source, FAILED(hr) ? HResultText(hr) : L"Не у всех записей доступен статус IsActive.");
        else if (!activeCount) AddFinding(rows, AuditRisk::Info, L"Активные угрозы Defender", L"В списке не найдено",
            L"Записей: " + std::to_wstring(threatCount), source, L"Это данные антивируса, а не новое сканирование файлов.");
    }

    struct EvtCloser { void operator()(void* p) const noexcept { EvtClose(p); } };
    using EventHandle = std::unique_ptr<void, EvtCloser>;

    std::wstring EventTime(ULONGLONG t)
    {
        FILETIME utc{ static_cast<DWORD>(t), static_cast<DWORD>(t >> 32) }, local{};
        SYSTEMTIME st{};
        if (!FileTimeToLocalFileTime(&utc, &local) || !FileTimeToSystemTime(&local, &st)) return L"Нет даты";
        wchar_t s[40]{};
        swprintf_s(s, ARRAYSIZE(s), L"%02u.%02u.%04u %02u:%02u", static_cast<unsigned>(st.wDay),
            static_cast<unsigned>(st.wMonth), static_cast<unsigned>(st.wYear), static_cast<unsigned>(st.wHour), static_cast<unsigned>(st.wMinute));
        return s;
    }

    void ScanDefenderEvents(Findings& rows)
    {
        const auto channel = L"Microsoft-Windows-Windows Defender/Operational";
        constexpr unsigned limit = 40;
        const auto filter = L"*[System[(EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119) "
            L"and TimeCreated[timediff(@SystemTime) <= 2592000000]]]";
        const EventHandle query(EvtQuery(nullptr, channel, filter, EvtQueryChannelPath | EvtQueryReverseDirection));
        if (!query) {
            const DWORD error = GetLastError();
            AddFinding(rows, AuditRisk::Unknown, L"Журнал Defender (30 дней)", L"Недоступен", L"—", channel,
                ErrorCode(L"EvtQuery", error) + L"\r\nЖурнал может отсутствовать на старой Windows или при использовании другого продукта.");
            return;
        }
        LPCWSTR paths[] = { L"Event/System/EventID", L"Event/System/TimeCreated/@SystemTime",
            L"Event/EventData/Data[@Name='Threat Name']", L"Event/EventData/Data[@Name='Path']",
            L"Event/EventData/Data[@Name='Action Name']", L"Event/EventData/Data[@Name='Error Code']" };
        const EventHandle context(EvtCreateRenderContext(static_cast<DWORD>(ARRAYSIZE(paths)), paths, EvtRenderContextValues));
        if (!context) {
            AddFinding(rows, AuditRisk::Unknown, L"Журнал Defender", L"Ошибка чтения полей", L"—", channel, ErrorCode(L"EvtCreateRenderContext", GetLastError()));
            return;
        }
        unsigned count = 0;
        bool incomplete = false;
        for (; count < limit; ++count) {
            EVT_HANDLE raw = nullptr;
            DWORD returned = 0;
            if (!EvtNext(query.get(), 1, &raw, 2000, 0, &returned)) {
                const auto err = GetLastError();
                if (err != ERROR_NO_MORE_ITEMS) {
                    incomplete = true;
                    AddFinding(rows, AuditRisk::Unknown, L"Журнал Defender", L"Проверка неполная", L"—", channel, ErrorCode(L"EvtNext", err));
                }
                break;
            }
            const EventHandle event(raw);
            DWORD bytes = 0, properties = 0;
            if (EvtRender(context.get(), event.get(), EvtRenderEventValues, 0, nullptr, &bytes, &properties) ||
                GetLastError() != ERROR_INSUFFICIENT_BUFFER || bytes < sizeof(EVT_VARIANT) * ARRAYSIZE(paths) || bytes > 1024 * 1024) {
                incomplete = true; continue;
            }
            std::vector<BYTE> buffer(bytes);
            if (!EvtRender(context.get(), event.get(), EvtRenderEventValues, bytes, buffer.data(), &bytes, &properties) ||
                properties != ARRAYSIZE(paths)) {
                incomplete = true; continue;
            }
            const auto* v = reinterpret_cast<const EVT_VARIANT*>(buffer.data());
            const unsigned id = v[0].Type == EvtVarTypeUInt16 ? v[0].UInt16Val :
                v[0].Type == EvtVarTypeUInt32 ? v[0].UInt32Val : 0;
            if (id < 1116 || id > 1119) { incomplete = true; continue; }
            const auto date = v[1].Type == EvtVarTypeFileTime ? EventTime(v[1].FileTimeVal) : L"Нет даты";
            const auto field = [&](unsigned i) -> std::wstring {
                return v[i].Type == EvtVarTypeString && v[i].StringVal ? v[i].StringVal : L"Нет данных";
                };
            const auto name = field(2), path = field(3), action = field(4), code = field(5);
            const auto risk = id == 1117 ? AuditRisk::Info : AuditRisk::Review;
            const wchar_t* label = id == 1116 ? L"Обнаружение (история)" : id == 1117 ? L"Зафиксировано действие" :
                id == 1118 ? L"Ошибка устранения (история)" : L"Критическая ошибка устранения (история)";
            AddFinding(rows, risk, name, label, date, L"Defender / " + std::to_wstring(id),
                std::wstring(L"Дата: ") + date + L"\r\nОбъект: " + path + L"\r\nДействие: " + action +
                L"\r\nКод: " + code + L"\r\nИсторическое событие; не определяет, остаётся ли угроза активной.");
        }
        if (incomplete) AddFinding(rows, AuditRisk::Unknown, L"Журнал Defender", L"Часть событий не прочитана", L"—", channel, L"История неполная.");
        if (count == limit) AddFinding(rows, AuditRisk::Info, L"Журнал Defender", L"Последние 40 событий", L"За 30 дней", channel, L"Вывод ограничен последними 40 событиями обнаружения и реагирования.");
        if (!count && !incomplete) AddFinding(rows, AuditRisk::Info, L"Журнал Defender (30 дней)", L"События 1116–1119 не найдены",
            L"—", channel, L"Отсутствие записей не доказывает отсутствие вредоносных файлов. Журнал мог быть очищен.");
    }

    Findings CollectAntivirus()
    {
        Findings rows;
        WSC_SECURITY_PROVIDER_HEALTH health{};
        const auto hr = WscGetSecurityProviderHealth(WSC_SECURITY_PROVIDER_ANTIVIRUS, &health);
        const bool healthy = hr == S_OK && health == WSC_SECURITY_PROVIDER_HEALTH_GOOD;
        AuditRisk risk = AuditRisk::Unknown;
        std::wstring state = L"Нет данных";
        if (hr == S_OK) {
            switch (health) {
            case WSC_SECURITY_PROVIDER_HEALTH_GOOD: risk = AuditRisk::Okay; state = L"Защита в норме по данным Windows"; break;
            case WSC_SECURITY_PROVIDER_HEALTH_POOR: risk = AuditRisk::Critical; state = L"Windows сообщает о проблеме защиты"; break;
            case WSC_SECURITY_PROVIDER_HEALTH_SNOOZE: risk = AuditRisk::Review; state = L"Защита приостановлена"; break;
            case WSC_SECURITY_PROVIDER_HEALTH_NOTMONITORED: state = L"Не отслеживается"; break;
            default: break;
            }
        }
        else if (hr == S_FALSE) state = L"Центр безопасности не работает";
        AddFinding(rows, risk, L"Общее состояние антивируса", state, L"—", L"Центр безопасности Windows",
            L"Суммарная оценка Windows, не результат сканирования. Код API: " + HResultText(hr));
        ComSession com;
        if (SUCCEEDED(com.hr)) {
            const auto security = CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_DEFAULT,
                RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);
            if (FAILED(security) && security != RPC_E_TOO_LATE)
                AddFinding(rows, AuditRisk::Unknown, L"COM/WMI", L"Ошибка настройки", L"—", L"Windows", HResultText(security));
            bool healthyProduct = false;
            if (!ScanRegisteredProducts(rows, healthyProduct)) ScanRegisteredFallback(rows);
            ScanDefenderWmi(rows, healthy || healthyProduct);
        }
        else AddFinding(rows, AuditRisk::Unknown, L"COM/WMI", L"Недоступно", L"—", L"Windows", HResultText(com.hr));
        ScanDefenderEvents(rows);
        SortFindings(rows);
        return rows;
    }

    // Local watch list. A name match is evidence to review, never proof of infection.
    // Rule names are display labels, patterns are literal strings, never commands.
    enum class NameMatch { Exact, Prefix, Contains };
    struct SoftwareRule {
        std::wstring name, labels, executables, reason;
        NameMatch mode = NameMatch::Exact;
    };
    using SoftwareRuleList = std::vector<SoftwareRule>;
    constexpr size_t MaxRules = 500;
    constexpr DWORD MaxRulesBytes = 2 * 1024 * 1024;

    std::wstring TrimRuleText(const std::wstring& s)
    {
        const auto begin = s.find_first_not_of(L" \t");
        if (begin == std::wstring::npos) return {};
        return s.substr(begin, s.find_last_not_of(L" \t") - begin + 1);
    }

    std::vector<std::wstring> SplitRuleText(const std::wstring& s, wchar_t separator)
    {
        std::vector<std::wstring> out;
        size_t begin = 0;
        for (;;) {
            const auto end = s.find(separator, begin);
            out.push_back(s.substr(begin, end == std::wstring::npos ? end : end - begin));
            if (end == std::wstring::npos) return out;
            begin = end + 1;
        }
    }

    const wchar_t* MatchModeLabel(NameMatch mode)
    {
        switch (mode) {
        case NameMatch::Exact: return L"Точное название";
        case NameMatch::Prefix: return L"Начало названия";
        case NameMatch::Contains: return L"Содержит текст";
        }
        return L"—";
    }

    bool RuleTextValid(const std::wstring& s, size_t max)
    {
        if (s.size() > max) return false;
        for (const auto ch : s) if (ch < 32 || ch == 127) return false;
        return true;
    }

    bool NormalizeRule(SoftwareRule& rule, std::wstring& error)
    {
        if (!RuleTextValid(rule.name, 120) || !RuleTextValid(rule.labels, 1024) ||
            !RuleTextValid(rule.executables, 1024) || !RuleTextValid(rule.reason, 512)) {
            error = L"Слишком длинное поле или недопустимый управляющий символ."; return false;
        }
        rule.name = TrimRuleText(rule.name);
        rule.labels = TrimRuleText(rule.labels);
        rule.executables = TrimRuleText(rule.executables);
        rule.reason = TrimRuleText(rule.reason);
        if (rule.name.empty() || (rule.labels.empty() && rule.executables.empty())) {
            error = L"Укажите имя правила и хотя бы один шаблон названия или EXE."; return false;
        }
        const auto normalizePatterns = [&](std::wstring& field, bool exe) {
            if (field.empty()) return true;
            std::wstring joined;
            for (const auto& source : SplitRuleText(field, L'|')) {
                const auto part = TrimRuleText(source);
                if (part.empty()) { error = L"Пустой шаблон между разделителями |."; return false; }
                if (exe && (part.size() <= 4 || !SameName(part.substr(part.size() - 4), L".exe") ||
                    part.find_first_of(L"\\/:*?\"<>") != std::wstring::npos)) {
                    error = L"Укажите только имена EXE, например app.exe, без пути, масок и аргументов."; return false;
                }
                if (!joined.empty()) joined += L"|";
                joined += part;
            }
            field = std::move(joined);
            return true;
            };
        return normalizePatterns(rule.labels, false) && normalizePatterns(rule.executables, true);
    }

    bool MatchRuleName(const std::wstring& label, const std::wstring& pattern, NameMatch mode)
    {
        if (label.empty() || pattern.empty()) return false;
        if (mode == NameMatch::Exact) return SameName(label, pattern);
        if (label.size() < pattern.size()) return false;
        if (mode == NameMatch::Prefix) {
            return SameName(label.substr(0, pattern.size()), pattern) &&
                (label.size() == pattern.size() || std::wstring(L" ._(-\t").find(label[pattern.size()]) != std::wstring::npos);
        }
        for (size_t i = 0; i <= label.size() - pattern.size(); ++i)
            if (SameName(label.substr(i, pattern.size()), pattern)) return true;
        return false;
    }

    struct SoftwareMatch {
        const SoftwareRule* rule = nullptr;
        std::wstring pattern;
        bool executable = false;
    };

    SoftwareMatch MatchSoftware(const SoftwareRuleList& rules, const std::wstring& label, const std::wstring& command)
    {
        const auto name = TrimRuleText(label);
        const auto exe = ExecutableName(command);
        // Name matches take precedence; first matching rule in visible list order wins.
        if (!name.empty()) for (const auto& rule : rules) {
            if (rule.labels.empty()) continue;
            for (const auto& pattern : SplitRuleText(rule.labels, L'|'))
                if (MatchRuleName(name, pattern, rule.mode)) return { &rule, pattern, false };
        }
        if (!exe.empty()) for (const auto& rule : rules) {
            if (rule.executables.empty()) continue;
            for (const auto& pattern : SplitRuleText(rule.executables, L'|'))
                if (SameName(exe, pattern)) return { &rule, pattern, true };
        }
        return {};
    }

    std::wstring MatchDetails(const SoftwareMatch& match)
    {
        if (!match.rule) return L"Совпадения с локальным списком нет. Это не оценка безопасности.";
        return L"Правило: " + match.rule->name + L"\r\nРежим: " +
            (match.executable ? L"Точное имя EXE" : MatchModeLabel(match.rule->mode)) +
            L"\r\nШаблон: " + match.pattern + L"\r\n" + match.rule->reason;
    }

    const SoftwareRuleList DefaultSoftwareRules = {
        {L"360 Total Security", L"360 total security|360 security|360 antivirus", L"360tray.exe|360sd.exe|360safe.exe|qhsafemain.exe|qhactivedefense.exe", L"Проверьте, согласована ли установка антивируса.", NameMatch::Prefix},
        {L"WPS Office", L"wps office|kingsoft office|wps office for pc", L"wps.exe|wpscloudsvr.exe|wpscenter.exe", L"Офисное ПО из списка контроля; может быть установлено легитимно.", NameMatch::Prefix},
        {L"Amigo", L"amigo|амиго", L"amigo.exe", L"Проверьте происхождение и необходимость программы.", NameMatch::Prefix},
        {L"Mail.ru Guard", L"guard.mail.ru|mail.ru guard|защитник mail.ru|mail.ru updater", L"guardmailru.exe|mailruupdater.exe|mrupdater.exe", L"Проверьте нежелательный компонент или пакетную установку.", NameMatch::Prefix},
        {L"PC App Store", L"pc app store|pcappstore", L"pcappstore.exe", L"Проверьте происхождение и необходимость магазина приложений.", NameMatch::Prefix},
        {L"DriverPack", L"driverpack|driverpack solution", L"driverpack.exe|driverpacksolution.exe|driverpackonline.exe", L"Пакетная установка драйверов и дополнительных предложений.", NameMatch::Prefix},
        {L"Driver Booster", L"driver booster|iobit driver booster", L"driverbooster.exe|driverboosterpro.exe", L"Стороннее средство обновления драйверов.", NameMatch::Prefix},
        {L"Avast Cleanup", L"avast cleanup|avast cleanup premium", L"", L"Стороннее средство оптимизации; проверьте согласование.", NameMatch::Prefix},
        {L"IObit Software Updater", L"iobit software updater", L"", L"Стороннее средство автоматического обновления ПО.", NameMatch::Prefix},
        {L"Advanced SystemCare", L"advanced systemcare|iobit advanced systemcare", L"ascservice.exe", L"Сторонний оптимизатор; проверьте издателя и необходимость.", NameMatch::Prefix},
        {L"ByteFence", L"bytefence|bytefence anti-malware", L"bytefence.exe|bytefence-service.exe", L"Проверьте наличие согласия на установку.", NameMatch::Prefix},
        {L"Активатор KMS", L"kmspico|kmsauto|microsoft toolkit|autokms", L"kmspico.exe|kmsauto.exe|kmsauto net.exe|autokms.exe|microsoft toolkit.exe", L"Предполагаемый неофициальный активатор. Проверьте лицензию и происхождение файла.", NameMatch::Prefix},
        {L"Майнер", L"xmrig|nicehash miner|lolminer|nbminer", L"xmrig.exe|nicehashminer.exe|lolminer.exe|nbminer.exe", L"Проверьте согласование использования вычислительных ресурсов; совпадение имени не доказывает вредоносность.", NameMatch::Prefix},
    };

    // UTF-8 TSV file, with a versioned header. Empty list is deliberately preserved.
    std::wstring SerializeRules(const SoftwareRuleList& rules)
    {
        std::wstring text = L"SecAuditRules\t1\n";
        for (const auto& r : rules)
            text += std::to_wstring(static_cast<int>(r.mode)) + L"\t" + r.name + L"\t" +
            r.labels + L"\t" + r.executables + L"\t" + r.reason + L"\n";
        return text;
    }

    bool ParseRules(const std::wstring& text, SoftwareRuleList& out, std::wstring& error)
    {
        auto lines = SplitRuleText(text, L'\n');
        for (auto& line : lines) if (!line.empty() && line.back() == L'\r') line.pop_back();
        if (!lines.empty() && !lines.front().empty() && lines.front()[0] == 0xFEFF) lines.front().erase(0, 1);
        if (lines.empty() || lines.front() != L"SecAuditRules\t1") {
            error = L"Неверный заголовок или версия файла правил."; return false;
        }
        SoftwareRuleList result;
        for (size_t i = 1; i < lines.size(); ++i) {
            if (lines[i].empty()) continue;
            const auto fields = SplitRuleText(lines[i], L'\t');
            if (fields.size() != 5 || (fields[0] != L"0" && fields[0] != L"1" && fields[0] != L"2")) {
                error = L"Неверный формат строки " + std::to_wstring(i + 1); return false;
            }
            SoftwareRule r{ fields[1], fields[2], fields[3], fields[4], static_cast<NameMatch>(fields[0][0] - L'0') };
            if (!NormalizeRule(r, error)) { error = L"Строка " + std::to_wstring(i + 1) + L": " + error; return false; }
            if (result.size() >= MaxRules) { error = L"Слишком много правил."; return false; }
            for (const auto& old : result) if (SameName(old.name, r.name)) {
                error = L"Повторяющееся имя правила: " + r.name; return false;
            }
            result.push_back(std::move(r));
        }
        out = std::move(result);
        return true;
    }

    struct RuleConfig {
        SoftwareRuleList rules = DefaultSoftwareRules;
        std::wstring path, error;
        bool custom = false;
    };

    std::wstring RulesPath()
    {
        std::vector<wchar_t> image(32768);
        const auto n = GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size()));
        if (!n || n >= image.size()) return {};
        const std::wstring path(image.data(), n);
        const auto slash = path.find_last_of(L"\\/");
        return slash == std::wstring::npos ? L"" : path.substr(0, slash + 1) + L"SecAuditRules.tsv";
    }

    RuleConfig LoadRuleConfig()
    {
        RuleConfig config;
        config.path = RulesPath();
        if (config.path.empty()) { config.error = L"Не удалось определить путь к файлу правил."; return config; }
        HANDLE raw = CreateFileW(config.path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (raw == INVALID_HANDLE_VALUE) {
            const auto code = GetLastError();
            if (code != ERROR_FILE_NOT_FOUND) config.error = ErrorCode(L"Не удалось открыть файл правил", code);
            return config;
        }
        const std::unique_ptr<void, SnapshotClose> file(raw);
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(file.get(), &size) || size.QuadPart <= 0 || size.QuadPart > MaxRulesBytes) {
            config.error = L"Пустой, слишком большой или недоступный файл правил."; return config;
        }
        std::string bytes(static_cast<size_t>(size.QuadPart), '\0');
        DWORD actual = 0;
        if (!ReadFile(file.get(), &bytes[0], static_cast<DWORD>(bytes.size()), &actual, nullptr) || actual != bytes.size()) {
            config.error = L"Не удалось прочитать файл правил полностью."; return config;
        }
        const int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(), static_cast<int>(bytes.size()), nullptr, 0);
        if (length <= 0) { config.error = L"Файл правил должен быть в UTF-8."; return config; }
        std::wstring text(static_cast<size_t>(length), L'\0');
        if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes.data(), static_cast<int>(bytes.size()), &text[0], length) != length ||
            !ParseRules(text, config.rules, config.error)) {
            if (config.error.empty()) config.error = L"Ошибка декодирования файла правил.";
            return config;
        }
        config.custom = true;
        return config;
    }

    bool WriteRuleConfig(const std::wstring& path, const SoftwareRuleList& rules, std::wstring& error)
    {
        if (path.empty()) { error = L"Путь к файлу правил недоступен."; return false; }
        const auto text = SerializeRules(rules);
        const int length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
        if (length <= 0 || length > static_cast<int>(MaxRulesBytes)) { error = L"Ошибка UTF-8 или слишком большой файл."; return false; }
        std::string bytes(static_cast<size_t>(length), '\0');
        if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), &bytes[0], length, nullptr, nullptr) != length) {
            error = L"Не удалось подготовить файл правил."; return false;
        }
        // Same-directory temporary file + atomic replacement; never truncate the existing list.
        const auto base = path + L".tmp-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
        std::wstring temporary;
        HANDLE raw = INVALID_HANDLE_VALUE;
        for (unsigned i = 0; i < 10; ++i) {
            temporary = base + L"-" + std::to_wstring(i);
            raw = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (raw != INVALID_HANDLE_VALUE) break;
            if (GetLastError() != ERROR_FILE_EXISTS && GetLastError() != ERROR_ALREADY_EXISTS) break;
        }
        if (raw == INVALID_HANDLE_VALUE) { error = ErrorCode(L"Не удалось создать файл рядом с EXE", GetLastError()); return false; }
        DWORD written = 0;
        const BOOL okay = WriteFile(raw, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr);
        const BOOL flushed = okay && written == bytes.size() ? FlushFileBuffers(raw) : FALSE;
        CloseHandle(raw);
        if (!flushed) { DeleteFileW(temporary.c_str()); error = L"Не удалось сохранить данные правил полностью."; return false; }
        if (!MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            const auto code = GetLastError();
            DeleteFileW(temporary.c_str());
            error = ErrorCode(L"Не удалось заменить файл правил", code); return false;
        }
        return true;
    }

    void SoftwareIssue(Findings& rows, const std::wstring& scope, DWORD error)
    {
        const auto details = scope + L": код " + std::to_wstring(error);
        for (const auto& row : rows) if (row.risk == AuditRisk::Unknown && row.details == details) return;
        AddFinding(rows, AuditRisk::Unknown, L"Источник недоступен", L"—", L"—", scope, details);
    }

    void InventoryUninstall(HKEY root, const std::wstring& prefix, REGSAM view,
        const std::wstring& scope, Findings& rows, const SoftwareRuleList& rules)
    {
        HKEY raw = nullptr;
        auto status = RegOpenKeyExW(root, (prefix + L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall").c_str(),
            0, KEY_READ | view, &raw);
        if (KeyAbsent(status)) return;
        const std::wstring source = scope + L" / Uninstall";
        if (status != ERROR_SUCCESS) { SoftwareIssue(rows, source, status); return; }
        const RegistryKey key(raw);
        for (DWORD i = 0;; ++i) {
            wchar_t subkey[256]{};
            DWORD length = ARRAYSIZE(subkey);
            status = RegEnumKeyExW(key.get(), i, subkey, &length, nullptr, nullptr, nullptr, nullptr);
            if (status == ERROR_NO_MORE_ITEMS) break;
            if (status != ERROR_SUCCESS) { SoftwareIssue(rows, source, status); break; }
            HKEY childRaw = nullptr;
            status = RegOpenKeyExW(key.get(), subkey, 0, KEY_QUERY_VALUE | view, &childRaw);
            if (KeyAbsent(status)) continue;
            if (status != ERROR_SUCCESS) { SoftwareIssue(rows, source, status); continue; }
            const RegistryKey child(childRaw);
            std::wstring name, version, publisher, location;
            status = ReadRegistryText(child.get(), L"DisplayName", name);
            if (KeyAbsent(status) || status == ERROR_DATATYPE_MISMATCH) continue;
            if (status != ERROR_SUCCESS) { SoftwareIssue(rows, source, status); continue; }
            if (name.empty()) continue;
            ReadRegistryText(child.get(), L"DisplayVersion", version);
            ReadRegistryText(child.get(), L"Publisher", publisher);
            ReadRegistryText(child.get(), L"InstallLocation", location);
            const auto match = MatchSoftware(rules, name, L"");
            const auto* rule = match.rule;
            const auto details = L"Название: " + name + L"\r\nВерсия: " + OrUnknown(version) +
                L"\r\nИздатель: " + OrUnknown(publisher) + L"\r\nПапка: " + OrUnknown(location) +
                L"\r\nИсточник: " + source + L"\r\nКлюч: " + subkey +
                L"\r\n" + MatchDetails(match);
            if (root == HKEY_USERS && view == KEY_WOW64_32KEY) {
                const auto suffix = std::wstring(L" x86 / Uninstall");
                const auto otherSource = source.substr(0, source.size() - suffix.size()) + L" x64 / Uninstall";
                const auto combinedSource = source.substr(0, source.size() - suffix.size()) + L" x64/x86 / Uninstall";
                auto otherDetails = details;
                const auto sourceLine = L"\r\nИсточник: " + source + L"\r\n";
                const auto pos = otherDetails.rfind(sourceLine);
                if (pos != std::wstring::npos) {
                    otherDetails.replace(pos, sourceLine.size(), L"\r\nИсточник: " + otherSource + L"\r\n");
                    const auto duplicate = std::find_if(rows.begin(), rows.end(), [&](const Finding& row) {
                        return row.source == otherSource && row.details == otherDetails;
                        });
                    if (duplicate != rows.end()) {
                        duplicate->source = combinedSource;
                        duplicate->details = details;
                        duplicate->details.replace(pos, sourceLine.size(), L"\r\nИсточник: " + combinedSource + L"\r\n");
                        continue;
                    }
                }
            }
            AddFinding(rows, rule ? AuditRisk::Review : AuditRisk::Info, name, OrUnknown(version),
                OrUnknown(publisher), source, details);
        }
    }

    void InventoryRun(HKEY root, const std::wstring& prefix, REGSAM view,
        const std::wstring& scope, bool once, Findings& rows, const SoftwareRuleList& rules)
    {
        const auto kind = once ? L"RunOnce" : L"Run";
        const std::wstring source = scope + L" / " + kind;
        HKEY raw = nullptr;
        auto status = RegOpenKeyExW(root, (prefix + L"Software\\Microsoft\\Windows\\CurrentVersion\\" + kind).c_str(),
            0, KEY_QUERY_VALUE | view, &raw);
        if (KeyAbsent(status)) return;
        if (status != ERROR_SUCCESS) { SoftwareIssue(rows, source, status); return; }
        const RegistryKey key(raw);
        DWORD maxName = 0;
        status = RegQueryInfoKeyW(key.get(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &maxName, nullptr, nullptr, nullptr);
        if (status != ERROR_SUCCESS) { SoftwareIssue(rows, source, status); return; }
        std::vector<wchar_t> valueName(maxName + 1);
        for (DWORD i = 0;; ++i) {
            DWORD length = static_cast<DWORD>(valueName.size());
            status = RegEnumValueW(key.get(), i, valueName.data(), &length, nullptr, nullptr, nullptr, nullptr);
            if (status == ERROR_NO_MORE_ITEMS) break;
            if (status != ERROR_SUCCESS) { SoftwareIssue(rows, source, status); break; }
            std::wstring command;
            status = ReadRegistryText(key.get(), valueName.data(), command);
            if (KeyAbsent(status) || status == ERROR_DATATYPE_MISMATCH) continue;
            if (status != ERROR_SUCCESS) { SoftwareIssue(rows, source, status); continue; }
            const auto match = MatchSoftware(rules, valueName.data(), command);
            const auto* rule = match.rule;
            if (!rule) continue;
            // Do not display command-line arguments, which may contain credentials.
            AddFinding(rows, AuditRisk::Review, rule->name, L"Автозапуск", ExecutableName(command), source,
                std::wstring(L"Значение реестра: ") + valueName.data() + L"\r\nФайл: " + ExecutableName(command) + L"\r\n" + MatchDetails(match));
        }
    }

    Findings CollectSoftware(const RuleConfig& config)
    {
        Findings rows;
        const auto& rules = config.rules;
        if (!config.error.empty()) AddFinding(rows, AuditRisk::Unknown, L"Файл правил недоступен", L"Использован встроенный список", L"—",
            L"Правила ПО", config.error);
        if (rules.empty()) AddFinding(rows, AuditRisk::Unknown, L"Список контроля пуст", L"Проверка совпадений отключена", L"—",
            L"Правила ПО", L"Добавьте правила или восстановите встроенный набор.");
        SYSTEM_INFO system{};
        GetNativeSystemInfo(&system);
        std::vector<REGSAM> views{ 0 };
        if (system.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 ||
            system.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64) views = { KEY_WOW64_64KEY, KEY_WOW64_32KEY };
        const auto scan = [&](HKEY root, const std::wstring& prefix, const std::wstring& base) {
            for (const auto view : views) {
                const auto scope = base + (view == KEY_WOW64_32KEY ? L" x86" : view == KEY_WOW64_64KEY ? L" x64" : L"");
                InventoryUninstall(root, prefix, view, scope, rows, rules);
                InventoryRun(root, prefix, view, scope, false, rows, rules);
                InventoryRun(root, prefix, view, scope, true, rows, rules);
            }
            };
        scan(HKEY_LOCAL_MACHINE, L"", L"Компьютер");
        for (DWORD i = 0;; ++i) {
            wchar_t name[256]{};
            DWORD length = ARRAYSIZE(name);
            const auto status = RegEnumKeyExW(HKEY_USERS, i, name, &length, nullptr, nullptr, nullptr, nullptr);
            if (status == ERROR_NO_MORE_ITEMS) break;
            if (status != ERROR_SUCCESS) { SoftwareIssue(rows, L"Загруженные профили", status); break; }
            PSID sid = nullptr;
            if (!ConvertStringSidToSidW(name, &sid)) continue;
            LocalFree(sid);
            scan(HKEY_USERS, std::wstring(name) + L"\\", name);
        }
        HANDLE raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (raw == INVALID_HANDLE_VALUE) SoftwareIssue(rows, L"Процессы", GetLastError());
        else {
            const std::unique_ptr<void, SnapshotClose> snapshot(raw);
            PROCESSENTRY32W entry{};
            entry.dwSize = sizeof(entry);
            if (!Process32FirstW(snapshot.get(), &entry)) SoftwareIssue(rows, L"Процессы", GetLastError());
            else {
                do {
                    const auto match = MatchSoftware(rules, L"", std::wstring(L"\"") + entry.szExeFile + L"\"");
                    const auto* rule = match.rule;
                    if (!rule) continue;
                    std::wstring path = entry.szExeFile;
                    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID);
                    if (process) {
                        const std::unique_ptr<void, SnapshotClose> handle(process);
                        std::vector<wchar_t> buffer(32768);
                        DWORD size = static_cast<DWORD>(buffer.size());
                        if (QueryFullProcessImageNameW(handle.get(), 0, buffer.data(), &size)) path.assign(buffer.data(), size);
                    }
                    AddFinding(rows, AuditRisk::Review, rule->name, L"Запущен процесс", entry.szExeFile, L"Процессы",
                        L"PID: " + std::to_wstring(entry.th32ProcessID) + L"\r\nФайл: " + path + L"\r\n" + MatchDetails(match));
                } while (Process32NextW(snapshot.get(), &entry));
                const auto status = GetLastError();
                if (status != ERROR_NO_MORE_FILES) SoftwareIssue(rows, L"Процессы", status);
            }
        }
        // Identical per-user uninstall rows exposed through both views are consolidated.
        // Distinct registrations and evidence from processes/Run are still counted separately.
        SortFindings(rows);
        return rows;
    }


    // Startup audit: inventory only. No commands, shortcuts, services or tasks are executed.
    struct LaunchTarget { std::wstring path, arguments; bool unquoted = false; };
    bool EndsWithAscii(const std::wstring& s, const std::wstring& suffix)
    {
        return s.size() >= suffix.size() && LowerAscii(s.substr(s.size() - suffix.size())) == suffix;
    }
    bool AbsoluteDrivePath(const std::wstring& p)
    {
        return p.size() >= 3 && ((p[0] >= L'A' && p[0] <= L'Z') || (p[0] >= L'a' && p[0] <= L'z')) &&
            p[1] == L':' && (p[2] == L'\\' || p[2] == L'/');
    }

    LaunchTarget ParseLaunch(const std::wstring& raw, bool service)
    {
        LaunchTarget target;
        const auto text = TrimRuleText(raw);
        if (text.empty()) return target;
        if (text.front() == L'"') {
            const auto end = text.find(L'"', 1);
            if (end != std::wstring::npos) {
                target.path = text.substr(1, end - 1);
                target.arguments = TrimRuleText(text.substr(end + 1));
            }
            return target;
        }
        const auto lower = LowerAscii(text);
        size_t end = std::wstring::npos;
        const wchar_t* extensions[] = { L".exe", L".com", L".bat", L".cmd", L".ps1", L".vbs", L".js", L".scr", L".dll" };
        for (const auto* ext : extensions) {
            const size_t length = std::wstring(ext).size();
            for (size_t pos = lower.find(ext); pos != std::wstring::npos; pos = lower.find(ext, pos + length)) {
                const size_t after = pos + length;
                if ((after == text.size() || text[after] == L' ' || text[after] == L'\t') && after < end) end = after;
            }
        }
        const auto firstSpace = text.find_first_of(L" \t");
        if (end == std::wstring::npos) end = firstSpace == std::wstring::npos ? text.size() : firstSpace;
        // Do not swallow an argument ending in .exe after a bare interpreter name.
        if (!AbsoluteDrivePath(text) && text.front() != L'%' && text.front() != L'\\' &&
            firstSpace != std::wstring::npos && firstSpace < end) end = firstSpace;
        target.path = text.substr(0, end);
        target.arguments = TrimRuleText(text.substr(end));
        target.unquoted = service && target.path.find_first_of(L" \t") != std::wstring::npos;
        return target;
    }

    std::wstring BaseName(const std::wstring& p)
    {
        const auto pos = p.find_last_of(L"\\/");
        return pos == std::wstring::npos ? p : p.substr(pos + 1);
    }

    bool RiskyPathText(const std::wstring& path)
    {
        auto p = LowerAscii(path);
        std::replace(p.begin(), p.end(), L'/', L'\\');
        return p.find(L"\\temp\\") != std::wstring::npos || p.find(L"\\downloads\\") != std::wstring::npos ||
            p.find(L"\\users\\public\\") != std::wstring::npos || p.find(L"%temp%") != std::wstring::npos ||
            p.find(L"%tmp%") != std::wstring::npos;
    }
    bool ScriptPath(const std::wstring& p)
    {
        return EndsWithAscii(p, L".ps1") || EndsWithAscii(p, L".vbs") || EndsWithAscii(p, L".js") ||
            EndsWithAscii(p, L".bat") || EndsWithAscii(p, L".cmd") || EndsWithAscii(p, L".wsf");
    }
    bool SuspiciousInterpreter(const LaunchTarget& t)
    {
        const auto base = LowerAscii(BaseName(t.path));
        const auto args = LowerAscii(t.arguments);
        if (base == L"powershell.exe" || base == L"pwsh.exe" || base == L"powershell" || base == L"pwsh") {
            // Match a literal argument token rather than a substring such as "-encoding".
            auto padded = L" " + args + L" ";
            std::replace(padded.begin(), padded.end(), L'\t', L' ');
            return padded.find(L" -encodedcommand ") != std::wstring::npos ||
                padded.find(L" -enc ") != std::wstring::npos || padded.find(L" -e ") != std::wstring::npos;
        }
        return base == L"mshta.exe" || base == L"mshta";
    }

    std::wstring ExpandAuditPath(std::wstring p, bool currentEnvironment)
    {
        p = TrimRuleText(p);
        if (p.size() > 1 && p.front() == L'"' && p.back() == L'"') p = p.substr(1, p.size() - 2);
        std::replace(p.begin(), p.end(), L'/', L'\\');
        const auto lower = LowerAscii(p);
        if (lower.compare(0, 4, L"\\??\\") == 0 && p.size() > 4 && AbsoluteDrivePath(p.substr(4))) p.erase(0, 4);
        if (lower.compare(0, 12, L"\\systemroot\\") == 0) p = L"%SystemRoot%" + p.substr(11);
        if (p.find(L'%') != std::wstring::npos) {
            if (!currentEnvironment) {
                // User-specific variables of another account must not use the auditor's environment.
                auto lowerPath = LowerAscii(p);
                for (const auto* allowed : { L"%systemroot%", L"%windir%", L"%systemdrive%" }) {
                    size_t pos = 0;
                    const auto len = std::wstring(allowed).size();
                    while ((pos = lowerPath.find(allowed, pos)) != std::wstring::npos) lowerPath.replace(pos, len, L" ");
                }
                if (lowerPath.find(L'%') != std::wstring::npos) return p;
            }
            const DWORD count = ExpandEnvironmentStringsW(p.c_str(), nullptr, 0);
            if (count && count < 32768) {
                std::vector<wchar_t> buffer(count);
                const DWORD written = ExpandEnvironmentStringsW(p.c_str(), buffer.data(), count);
                if (written && written <= count) p = buffer.data();
            }
        }
        return p;
    }

    struct SystemFileView {
        std::wstring system32, nativeAccess, wowDirectory;
    };

    const SystemFileView& StartupSystemFileView()
    {
        static const SystemFileView view = [] {
            SystemFileView result;
            wchar_t windows[MAX_PATH]{};
            const UINT count = GetSystemWindowsDirectoryW(windows, ARRAYSIZE(windows));
            if (!count || count >= ARRAYSIZE(windows)) return result;
            std::wstring root(windows, count);
            if (!root.empty() && root.back() == L'\\') root.pop_back();
            result.system32 = root + L"\\System32";
            result.nativeAccess = result.system32;
            SYSTEM_INFO native{};
            GetNativeSystemInfo(&native);
            BOOL wow = FALSE;
            const bool redirected = sizeof(void*) == 4 && IsWow64Process(GetCurrentProcess(), &wow) && wow;
            const bool os64 = redirected || native.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 ||
                native.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64;
            if (redirected || (sizeof(void*) == 4 && os64)) result.nativeAccess = root + L"\\Sysnative";
            if (os64) {
                wchar_t alternate[MAX_PATH]{};
                const UINT length = GetSystemWow64DirectoryW(alternate, ARRAYSIZE(alternate));
                if (length && length < ARRAYSIZE(alternate))
                    result.wowDirectory.assign(alternate, length);
            }
            return result;
        }();
        return view;
    }

    bool InDirectory(const std::wstring& path, const std::wstring& dir)
    {
        return !dir.empty() && path.size() >= dir.size() &&
            SameName(path.substr(0, dir.size()), dir) &&
            (path.size() == dir.size() || path[dir.size()] == L'\\');
    }

    // The auditor inspects the native system directory, independently of its own
    // bitness. Use the WOW64 alias only for file access; never rewrite the report.
    std::wstring StartupReadPath(const std::wstring& path)
    {
        const auto& view = StartupSystemFileView();
        if (InDirectory(path, view.system32))
            return view.nativeAccess + path.substr(view.system32.size());
        return path;
    }

    // Only inspect plain local drive paths. Reject device/UNC paths, ADS, relative segments
    // and reparse points; no SearchPath, shortcut resolution, or network-file probing.
    enum class LocalPathState { Present, Missing, Unchecked };
    LocalPathState CheckLocalPath(const std::wstring& path, bool directory)
    {
        if (!AbsoluteDrivePath(path) || path.find_first_of(L"%*?\"<>|") != std::wstring::npos ||
            path.find(L':', 2) != std::wstring::npos) return LocalPathState::Unchecked;
        const auto root = path.substr(0, 3);
        if (GetDriveTypeW(root.c_str()) != DRIVE_FIXED) return LocalPathState::Unchecked;
        if (path.size() == 3) return directory ? LocalPathState::Present : LocalPathState::Unchecked;
        size_t pos = 3;
        while (pos < path.size()) {
            const auto slash = path.find(L'\\', pos);
            const auto end = slash == std::wstring::npos ? path.size() : slash;
            const auto part = path.substr(pos, end - pos);
            if (part.empty() || part == L"." || part == L".." || part.back() == L'.' || part.back() == L' ')
                return LocalPathState::Unchecked;
            const auto stem = LowerAscii(part.substr(0, part.find(L'.')));
            if (stem == L"con" || stem == L"prn" || stem == L"aux" || stem == L"nul" ||
                (stem.size() == 4 && (stem.compare(0, 3, L"com") == 0 || stem.compare(0, 3, L"lpt") == 0) &&
                    stem[3] >= L'1' && stem[3] <= L'9')) return LocalPathState::Unchecked;
            const auto prefix = path.substr(0, end);
            const auto access = StartupReadPath(prefix);
            const auto attr = GetFileAttributesW(access.c_str());
            if (attr == INVALID_FILE_ATTRIBUTES) {
                const auto error = GetLastError();
                // Failure to inspect the virtual Sysnative root is not proof
                // that a file below the native System32 directory is absent.
                if (!SameName(access, prefix) && SameName(prefix, StartupSystemFileView().system32))
                    return LocalPathState::Unchecked;
                return KeyAbsent(error) ? LocalPathState::Missing : LocalPathState::Unchecked;
            }
            if (attr & FILE_ATTRIBUTE_REPARSE_POINT) return LocalPathState::Unchecked;
            const bool isDir = (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
            if (end == path.size()) return isDir == directory ? LocalPathState::Present : LocalPathState::Unchecked;
            if (!isDir) return LocalPathState::Unchecked;
            pos = end + 1;
        }
        return LocalPathState::Unchecked;
    }

    struct AclObservation {
        bool known = false, broad = false;
        std::wstring detail;
    };
    AclObservation BroadAcl(PSECURITY_DESCRIPTOR sd, DWORD mask)
    {
        AclObservation result;
        if (!sd || !IsValidSecurityDescriptor(sd)) return result;
        PACL acl = nullptr;
        BOOL present = FALSE, defaulted = FALSE;
        if (!GetSecurityDescriptorDacl(sd, &present, &acl, &defaulted)) return result;
        result.known = true;
        if (!present || !acl) {
            result.broad = true; result.detail = L"Нет ограничивающей DACL."; return result;
        }
        if (!IsValidAcl(acl)) { result.known = false; return result; }
        for (DWORD i = 0; i < acl->AceCount; ++i) {
            void* raw = nullptr;
            if (!GetAce(acl, i, &raw)) { result.known = false; continue; }
            const auto* header = static_cast<const ACE_HEADER*>(raw);
            if (header->AceType != ACCESS_ALLOWED_ACE_TYPE || (header->AceFlags & INHERIT_ONLY_ACE)) continue;
            if (header->AceSize < sizeof(ACCESS_ALLOWED_ACE)) { result.known = false; continue; }
            const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw);
            PSID sid = const_cast<DWORD*>(&ace->SidStart);
            if (!IsValidSid(sid)) { result.known = false; continue; }
            if ((ace->Mask & mask) && (IsBroadTrustee(sid) || IsWellKnownSid(sid, WinBuiltinGuestsSid))) {
                result.broad = true;
                if (!result.detail.empty()) result.detail += L", ";
                result.detail += SidString(sid);
            }
        }
        return result;
    }
    AclObservation FileAcl(const std::wstring& path, bool directory, DWORD mask)
    {
        if (CheckLocalPath(path, directory) != LocalPathState::Present) return {};
        const auto access = StartupReadPath(path);
        HANDLE raw = CreateFileW(access.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0), nullptr);
        if (raw == INVALID_HANDLE_VALUE) return {};
        const std::unique_ptr<void, SnapshotClose> file(raw);
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        const DWORD status = GetSecurityInfo(file.get(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
            nullptr, nullptr, nullptr, nullptr, &descriptor);
        const std::unique_ptr<void, decltype(&LocalFree)> mem(descriptor, &LocalFree);
        if (status != ERROR_SUCCESS) return {};
        return BroadAcl(descriptor, mask);
    }

    struct FileObservation {
        LocalPathState state = LocalPathState::Unchecked;
        AclObservation file, parent;
        std::wstring signature = L"Не проверена";
        bool badDigest = false;
        bool alternateUncertain = false;
    };
    struct StartupContext {
        const RuleConfig& config;
        Findings rows;
        std::map<std::wstring, FileObservation> files;
        unsigned signatures = 0;
        bool signatureLimit = false;
    };

    FileObservation InspectStartupFile(StartupContext& ctx, const std::wstring& path)
    {
        const auto key = LowerAscii(path);
        const auto old = ctx.files.find(key);
        if (old != ctx.files.end()) return old->second;
        FileObservation o;
        const auto access = StartupReadPath(path);
        o.state = CheckLocalPath(path, false);
        const auto& view = StartupSystemFileView();
        // A System32 path might belong to a 32-bit launcher. If the native file
        // is missing but the redirected candidate exists (or cannot be checked),
        // do not label the configured target as definitely missing.
        if (o.state == LocalPathState::Missing && !view.wowDirectory.empty() &&
            InDirectory(path, view.system32)) {
            const auto alternate = view.wowDirectory + path.substr(view.system32.size());
            if (CheckLocalPath(alternate, false) != LocalPathState::Missing) {
                o.state = LocalPathState::Unchecked;
                o.alternateUncertain = true;
            }
        }
        if (o.state == LocalPathState::Present) {
            constexpr DWORD fileWrite = GENERIC_ALL | GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE | WRITE_DAC | WRITE_OWNER;
            constexpr DWORD parentWrite = GENERIC_ALL | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER;
            o.file = FileAcl(path, false, fileWrite);
            const auto slash = path.find_last_of(L'\\');
            if (slash != std::wstring::npos) {
                const auto parent = path.substr(0, slash == 2 ? 3 : slash);
                o.parent = FileAcl(parent, true, parentWrite);
            }
            // Bounded, offline embedded Authenticode verification. Catalogs and revocation not checked.
            if (EndsWithAscii(path, L".exe") || EndsWithAscii(path, L".dll") || EndsWithAscii(path, L".sys")) {
                if (ctx.signatures >= 160) { ctx.signatureLimit = true; o.signature = L"Лимит проверки подписей"; }
                else {
                    WIN32_FILE_ATTRIBUTE_DATA metadata{};
                    if (GetFileAttributesExW(access.c_str(), GetFileExInfoStandard, &metadata) && !metadata.nFileSizeHigh &&
                        metadata.nFileSizeLow <= 64UL * 1024 * 1024) {
                        ++ctx.signatures;
                        WINTRUST_FILE_INFO info{};
                        info.cbStruct = sizeof(info);
                        info.pcwszFilePath = access.c_str();
                        WINTRUST_DATA data{};
                        data.cbStruct = sizeof(data);
                        data.dwUIChoice = WTD_UI_NONE;
                        data.fdwRevocationChecks = WTD_REVOKE_NONE;
                        data.dwUnionChoice = WTD_CHOICE_FILE;
                        data.pFile = &info;
                        data.dwStateAction = WTD_STATEACTION_VERIFY;
                        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
                        GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                        const LONG result = WinVerifyTrust(reinterpret_cast<HWND>(INVALID_HANDLE_VALUE), &action, &data);
                        data.dwStateAction = WTD_STATEACTION_CLOSE;
                        WinVerifyTrust(reinterpret_cast<HWND>(INVALID_HANDLE_VALUE), &action, &data);
                        o.badDigest = result == TRUST_E_BAD_DIGEST;
                        o.signature = result == ERROR_SUCCESS ? L"Встроенная подпись подтверждена локально" :
                            o.badDigest ? L"Подпись: несовпадение хеша" :
                            result == TRUST_E_NOSIGNATURE ? L"Встроенная подпись не найдена (каталог не проверен)" :
                            L"Встроенная подпись не подтверждена (" + HResultText(result) + L")";
                    }
                    else o.signature = L"Не проверена: размер или свойства файла";
                }
            }
        }
        ctx.files.emplace(key, o);
        return o;
    }

    void StartupProblem(StartupContext& ctx, const std::wstring& source, const std::wstring& detail)
    {
        AddFinding(ctx.rows, AuditRisk::Unknown, L"Проверка неполная", L"—", L"—", source, detail);
    }

    void AddLaunch(StartupContext& ctx, const std::wstring& name, const std::wstring& source,
        const std::wstring& state, const LaunchTarget& launch, bool enabled, bool privileged,
        bool currentEnvironment, const std::wstring& note = L"", const AclObservation& objectAcl = {}, bool checkObjectAcl = false)
    {
        const auto path = ExpandAuditPath(launch.path, currentEnvironment);
        const auto info = InspectStartupFile(ctx, path);
        std::vector<std::wstring> reasons;
        if (RiskyPathText(path) || RiskyPathText(launch.path)) reasons.push_back(L"Файл находится в Temp, Downloads или общей пользовательской папке.");
        if (privileged && LowerAscii(path).find(L"\\appdata\\") != std::wstring::npos)
            reasons.push_back(L"Запуск файла из AppData под SYSTEM или с запрошенным повышенным уровнем.");
        if (launch.unquoted) reasons.push_back(L"Путь службы с пробелами без кавычек; проверьте неоднозначность запуска.");
        if (ScriptPath(path)) reasons.push_back(L"Запуск скрипта; проверьте происхождение.");
        if (SuspiciousInterpreter(launch)) reasons.push_back(L"Особенность команды интерпретатора (закодированная команда или MSHTA); проверьте назначение.");
        if (info.state == LocalPathState::Missing) reasons.push_back(L"Локальный файл по указанному пути не найден.");
        if (info.badDigest) reasons.push_back(L"Проверка встроенной подписи выявила несовпадение хеша.");
        if (privileged && info.file.broad) reasons.push_back(L"Разрешающая ACE даёт широкой группе права изменения файла: " + info.file.detail);
        if (privileged && info.parent.broad) reasons.push_back(L"Разрешающая ACE в папке файла допускает удаление дочерних объектов или изменение разрешений: " + info.parent.detail);
        if (objectAcl.broad) reasons.push_back(L"Разрешающая ACE объекта службы даёт широкой группе права изменения конфигурации/удаления/ACL: " + objectAcl.detail);
        const auto rule = MatchSoftware(ctx.config.rules, name, L"\"" + launch.path + L"\"");
        if (rule.rule) reasons.push_back(MatchDetails(rule));
        std::wstring details = L"Состояние: " + state + L"\r\nИсточник: " + source + L"\r\nОбъект: " +
            (path.empty() ? L"Не определён" : path) + L"\r\n" + note + L"\r\nПодпись: " + info.signature;
        const auto& systemView = StartupSystemFileView();
        if (!systemView.wowDirectory.empty() && InDirectory(path, systemView.system32)) {
            details += L"\r\nSystem32: проверяется нативный системный каталог; фактическая разрядность запуска не определяется.";
            if (info.alternateUncertain)
                details += L"\r\nНативный файл не найден; объект в 32-битном каталоге существует или недоступен для проверки. Цель неоднозначна.";
        }
        const auto access = StartupReadPath(path);
        if (!SameName(access, path)) details += L"\r\nПуть чтения (WOW64): " + access;
        details += L"\r\nПрава файла: " + std::wstring(info.file.known ? L"DACL прочитана" : L"Не проверены");
        details += L"\r\nПрава папки: " + std::wstring(info.parent.known ? L"DACL прочитана" : L"Не проверены");
        details += L"\r\nАргументы запуска не выводятся (могут содержать секреты).";
        if (info.state == LocalPathState::Unchecked) details += L"\r\nПуть не проверен: относительный, сетевой, перенаправленный, переменная другого пользователя или другой неподдерживаемый объект.";
        if (!reasons.empty()) {
            details += L"\r\n\r\nПризнаки для проверки:";
            for (const auto& reason : reasons) details += L"\r\n• " + reason;
            details += L"\r\nACE не равна эффективным правам пользователя; учтите запреты, другие группы и политики.";
        }
        const bool incomplete = info.state == LocalPathState::Unchecked || (checkObjectAcl && !objectAcl.known) ||
            (privileged && info.state == LocalPathState::Present && (!info.file.known || !info.parent.known));
        AuditRisk risk = ((!reasons.empty() && enabled) || objectAcl.broad) ? AuditRisk::Review :
            incomplete && enabled ? AuditRisk::Unknown : AuditRisk::Info;
        if (!enabled && !reasons.empty()) details += L"\r\nЗапись отключена; признаки сохранены для справки.";
        AddFinding(ctx.rows, risk, name, state, path.empty() ? L"—" : path, source, details);
    }

    void AuditRunKey(StartupContext& ctx, HKEY root, const std::wstring& prefix, REGSAM view,
        const std::wstring& scope, const wchar_t* keyName, bool current)
    {
        const std::wstring keyPath = prefix + L"Software\\Microsoft\\Windows\\CurrentVersion\\" + keyName;
        const std::wstring source = L"Реестр / " + scope + L" / " + keyName;
        HKEY raw = nullptr;
        const auto status = RegOpenKeyExW(root, keyPath.c_str(), 0, KEY_QUERY_VALUE | view, &raw);
        if (KeyAbsent(status)) return;
        if (status != ERROR_SUCCESS) { StartupProblem(ctx, source, ErrorCode(L"RegOpenKeyEx", status)); return; }
        const RegistryKey key(raw);
        DWORD maxName = 0;
        const auto query = RegQueryInfoKeyW(key.get(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &maxName, nullptr, nullptr, nullptr);
        if (query != ERROR_SUCCESS) { StartupProblem(ctx, source, ErrorCode(L"RegQueryInfoKey", query)); return; }
        std::vector<wchar_t> name(maxName + 1);
        for (DWORD i = 0;; ++i) {
            DWORD length = static_cast<DWORD>(name.size());
            const auto code = RegEnumValueW(key.get(), i, name.data(), &length, nullptr, nullptr, nullptr, nullptr);
            if (code == ERROR_NO_MORE_ITEMS) break;
            if (code != ERROR_SUCCESS) { StartupProblem(ctx, source, ErrorCode(L"RegEnumValue", code)); break; }
            std::wstring command;
            const auto read = ReadRegistryText(key.get(), name.data(), command);
            if (read != ERROR_SUCCESS) {
                if (!KeyAbsent(read)) StartupProblem(ctx, source, ErrorCode(L"RegQueryValue", read));
                continue;
            }
            AddLaunch(ctx, name.data(), source, L"Запись настроена", ParseLaunch(command, false), true, false, current,
                L"Значение реестра присутствует; состояние переключателя StartupApproved отдельно не проверяется.");
        }
    }
    void AuditRunRegistry(StartupContext& ctx)
    {
        SYSTEM_INFO system{}; GetNativeSystemInfo(&system);
        std::vector<REGSAM> views{ 0 };
        if (system.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 || system.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64)
            views = { KEY_WOW64_64KEY, KEY_WOW64_32KEY };
        for (auto view : views) {
            const std::wstring scope = view == KEY_WOW64_32KEY ? L"HKLM x86" : L"HKLM";
            for (auto name : { L"Run", L"RunOnce", L"Policies\\Explorer\\Run" })
                AuditRunKey(ctx, HKEY_LOCAL_MACHINE, L"", view, scope, name, false);
        }
        // Current user's hive can be mapped to a loaded SID; other profiles use no user-specific expansion.
        std::wstring currentSid;
        HANDLE rawToken = nullptr;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawToken)) {
            const std::unique_ptr<void, SnapshotClose> token(rawToken);
            DWORD size = 0; GetTokenInformation(token.get(), TokenUser, nullptr, 0, &size);
            if (size) {
                std::vector<BYTE> data(size);
                if (GetTokenInformation(token.get(), TokenUser, data.data(), size, &size))
                    currentSid = SidString(reinterpret_cast<TOKEN_USER*>(data.data())->User.Sid);
            }
        }
        for (DWORD i = 0;; ++i) {
            wchar_t sidName[256]{};
            DWORD length = ARRAYSIZE(sidName);
            const auto code = RegEnumKeyExW(HKEY_USERS, i, sidName, &length, nullptr, nullptr, nullptr, nullptr);
            if (code == ERROR_NO_MORE_ITEMS) break;
            if (code != ERROR_SUCCESS) { StartupProblem(ctx, L"Реестр / HKU", ErrorCode(L"RegEnumKeyEx", code)); break; }
            PSID sid = nullptr;
            if (!ConvertStringSidToSidW(sidName, &sid)) continue;
            LocalFree(sid);
            const std::wstring prefix = std::wstring(sidName) + L"\\";
            for (auto name : { L"Run", L"RunOnce", L"Policies\\Explorer\\Run" })
                AuditRunKey(ctx, HKEY_USERS, prefix, 0, sidName, name, SameName(sidName, currentSid));
        }
    }

    struct FindCloseHandle { void operator()(void* h) const noexcept { FindClose(h); } };
    void AuditStartupFolder(StartupContext& ctx, int csidl, const wchar_t* source, bool current)
    {
        wchar_t folder[MAX_PATH]{};
        const auto hr = SHGetFolderPathW(nullptr, csidl | CSIDL_FLAG_DONT_VERIFY, nullptr, SHGFP_TYPE_CURRENT, folder);
        if (FAILED(hr)) { StartupProblem(ctx, source, L"Папка автозагрузки недоступна: " + HResultText(hr)); return; }
        const auto location = CheckLocalPath(folder, true);
        if (location == LocalPathState::Missing) return;
        if (location != LocalPathState::Present) { StartupProblem(ctx, source, L"Папка не проверена: не обычный локальный путь."); return; }
        const std::wstring prefix = std::wstring(folder) + L"\\";
        WIN32_FIND_DATAW entry{};
        HANDLE raw = FindFirstFileW((prefix + L"*").c_str(), &entry);
        if (raw == INVALID_HANDLE_VALUE) {
            const auto code = GetLastError();
            if (code != ERROR_FILE_NOT_FOUND) StartupProblem(ctx, source, ErrorCode(L"FindFirstFile", code));
            return;
        }
        const std::unique_ptr<void, FindCloseHandle> search(raw);
        do {
            if (entry.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) continue;
            if (SameName(entry.cFileName, L"desktop.ini")) continue;
            const std::wstring filename(entry.cFileName), file = prefix + filename;
            LaunchTarget launch;
            launch.path = file;
            std::wstring note = L"Файл в папке автозагрузки: " + file;
            if (EndsWithAscii(file, L".lnk")) {
                IShellLinkW* linkRaw = nullptr;
                auto h = CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, reinterpret_cast<void**>(&linkRaw));
                const ComPtr<IShellLinkW> link(linkRaw);
                IPersistFile* persistRaw = nullptr;
                if (SUCCEEDED(h) && link) h = link->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&persistRaw));
                const ComPtr<IPersistFile> persist(persistRaw);
                if (SUCCEEDED(h) && persist && CheckLocalPath(file, false) == LocalPathState::Present)
                    h = persist->Load(file.c_str(), STGM_READ);
                else if (SUCCEEDED(h)) h = E_FAIL;
                std::vector<wchar_t> path(32768), args(32768);
                if (SUCCEEDED(h) && link) h = link->GetPath(path.data(), static_cast<int>(path.size()), nullptr, SLGP_RAWPATH);
                if (SUCCEEDED(h) && path[0]) {
                    launch.path = path.data();
                    if (SUCCEEDED(link->GetArguments(args.data(), static_cast<int>(args.size())))) launch.arguments = args.data();
                }
                else {
                    AddFinding(ctx.rows, AuditRisk::Unknown, filename, L"Цель ярлыка недоступна", file, source,
                        note + L"\r\nЯрлык не разрешался через Resolve и не запускался.");
                    continue;
                }
            }
            else if (!EndsWithAscii(file, L".exe") && !EndsWithAscii(file, L".com") && !ScriptPath(file)) {
                AddFinding(ctx.rows, AuditRisk::Info, filename, L"Файл в папке автозагрузки", file, source,
                    note + L"\r\nОбработчик ассоциации файла не анализировался."); continue;
            }
            AddLaunch(ctx, filename, source, L"Файл присутствует", launch, true, false, current, note);
        } while (FindNextFileW(search.get(), &entry));
        const auto code = GetLastError();
        if (code != ERROR_NO_MORE_FILES) StartupProblem(ctx, source, ErrorCode(L"FindNextFile", code));
    }

    void AuditStartupServices(StartupContext& ctx)
    {
        const std::wstring source = L"Службы";
        const ServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE));
        if (!manager) { StartupProblem(ctx, source, ErrorCode(L"OpenSCManager", GetLastError())); return; }
        DWORD resume = 0;
        std::vector<BYTE> buffer(256 * 1024);
        for (;;) {
            DWORD needed = 0, count = 0;
            const DWORD previous = resume;
            const BOOL success = EnumServicesStatusExW(manager.get(), SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                buffer.data(), static_cast<DWORD>(buffer.size()), &needed, &count, &resume, nullptr);
            const DWORD code = success ? ERROR_SUCCESS : GetLastError();
            if (!success && code != ERROR_MORE_DATA) { StartupProblem(ctx, source, ErrorCode(L"EnumServicesStatusEx", code)); break; }
            const auto* list = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(buffer.data());
            for (DWORD i = 0; i < count; ++i) {
                const auto& item = list[i];
                const std::wstring name = item.lpServiceName;
                const ServiceHandle svc(OpenServiceW(manager.get(), name.c_str(), SERVICE_QUERY_CONFIG));
                DWORD size = 0;
                if (!svc || QueryServiceConfigW(svc.get(), nullptr, 0, &size) || GetLastError() != ERROR_INSUFFICIENT_BUFFER ||
                    size < sizeof(QUERY_SERVICE_CONFIGW) || size > 1024 * 1024) {
                    AddFinding(ctx.rows, AuditRisk::Unknown, name, L"Конфигурация недоступна", L"—", source, L"Не удалось получить конфигурацию службы.");
                    continue;
                }
                std::vector<BYTE> cfg(size);
                auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(cfg.data());
                if (!QueryServiceConfigW(svc.get(), config, size, &size)) {
                    AddFinding(ctx.rows, AuditRisk::Unknown, name, L"Конфигурация недоступна", L"—", source, ErrorCode(L"QueryServiceConfig", GetLastError()));
                    continue;
                }
                const bool running = item.ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING;
                const bool enabled = config->dwStartType != SERVICE_DISABLED || running;
                const std::wstring account = config->lpServiceStartName ? config->lpServiceStartName : L"";
                const bool privileged = SameName(account, L"LocalSystem") || SameName(account, L"NT AUTHORITY\\SYSTEM") ||
                    SameName(account, L"S-1-5-18");
                std::wstring state = running ? L"Работает / " : L"Не запущена / ";
                state += config->dwStartType == SERVICE_AUTO_START ? L"авто" : config->dwStartType == SERVICE_DISABLED ? L"отключена" :
                    config->dwStartType == SERVICE_DEMAND_START ? L"по запросу" : L"иной тип";
                AclObservation serviceAcl;
                const ServiceHandle aclHandle(OpenServiceW(manager.get(), name.c_str(), READ_CONTROL));
                if (aclHandle) {
                    DWORD bytes = 0;
                    if (!QueryServiceObjectSecurity(aclHandle.get(), DACL_SECURITY_INFORMATION, nullptr, 0, &bytes) &&
                        GetLastError() == ERROR_INSUFFICIENT_BUFFER && bytes && bytes < 1024 * 1024) {
                        std::vector<BYTE> sd(bytes);
                        if (QueryServiceObjectSecurity(aclHandle.get(), DACL_SECURITY_INFORMATION,
                            reinterpret_cast<PSECURITY_DESCRIPTOR>(sd.data()), bytes, &bytes)) {
                            serviceAcl = BroadAcl(sd.data(), GENERIC_ALL | GENERIC_WRITE | SERVICE_CHANGE_CONFIG | DELETE | WRITE_DAC | WRITE_OWNER);
                        }
                    }
                }
                const auto note = std::wstring(L"Отображаемое имя: ") + (item.lpDisplayName ? item.lpDisplayName : L"") +
                    L"\r\nУчётка службы: " + account + L"\r\nПроверка повышенных прав файла: только LocalSystem.\r\nDACL службы: " + (serviceAcl.known ? L"прочитана" : L"не получена");
                const auto launch = ParseLaunch(config->lpBinaryPathName ? config->lpBinaryPathName : L"", true);
                AddLaunch(ctx, name, source, state, launch, enabled, privileged, false, note, serviceAcl, true);
                // svchost services may load a separate DLL instead of an individual executable.
                HKEY dllRaw = nullptr;
                const auto dllKey = L"SYSTEM\\CurrentControlSet\\Services\\" + name + L"\\Parameters";
                const auto keyStatus = RegOpenKeyExW(HKEY_LOCAL_MACHINE, dllKey.c_str(), 0, KEY_QUERY_VALUE, &dllRaw);
                if (keyStatus == ERROR_SUCCESS) {
                    const RegistryKey key(dllRaw);
                    std::wstring dll;
                    const auto dllStatus = ReadRegistryText(key.get(), L"ServiceDll", dll);
                    if (dllStatus == ERROR_SUCCESS && !dll.empty()) {
                        LaunchTarget target; target.path = dll;
                        AddLaunch(ctx, name + L" (ServiceDll)", source, state, target, enabled, privileged, false, note);
                    }
                    else if (!KeyAbsent(dllStatus) && dllStatus != ERROR_SUCCESS) StartupProblem(ctx, source, name + L": ServiceDll недоступна.");
                }
                else if (!KeyAbsent(keyStatus)) StartupProblem(ctx, source, name + L": параметры службы недоступны.");
            }
            if (success) break;
            if (resume == previous || !count) { StartupProblem(ctx, source, L"Не удалось получить следующую страницу служб."); break; }
        }
    }

#ifdef _MSC_VER
    void AuditTaskFolder(StartupContext& ctx, ITaskFolder* folder, unsigned depth, unsigned& folders, unsigned& tasks)
    {
        if (depth > 32 || folders >= 500 || tasks >= 5000) return;
        ++folders;
        const std::wstring source = L"Планировщик";
        BSTR folderRaw = nullptr;
        folder->get_Path(&folderRaw);
        const Bstr folderName(folderRaw);
        const std::wstring scope = folderName ? folderName.get() : L"";
        IRegisteredTaskCollection* tasksRaw = nullptr;
        HRESULT hr = folder->GetTasks(TASK_ENUM_HIDDEN, &tasksRaw);
        const ComPtr<IRegisteredTaskCollection> collection(tasksRaw);
        if (FAILED(hr) || !collection) StartupProblem(ctx, source, scope + L": " + HResultText(hr));
        else {
            LONG count = 0;
            hr = collection->get_Count(&count);
            if (FAILED(hr)) StartupProblem(ctx, source, scope + L": " + HResultText(hr));
            else for (LONG i = 1; i <= count && tasks < 5000; ++i) {
                ++tasks;
                VariantValue index; index.data.vt = VT_I4; index.data.lVal = i;
                IRegisteredTask* taskRaw = nullptr;
                hr = collection->get_Item(index.data, &taskRaw);
                const ComPtr<IRegisteredTask> task(taskRaw);
                if (FAILED(hr) || !task) { StartupProblem(ctx, source, scope + L": " + HResultText(hr)); continue; }
                BSTR pathRaw = nullptr;
                task->get_Path(&pathRaw);
                const Bstr taskPath(pathRaw);
                const std::wstring name = taskPath ? taskPath.get() : scope + L" / " + std::to_wstring(i);
                VARIANT_BOOL active = VARIANT_FALSE;
                const bool enabledKnown = SUCCEEDED(task->get_Enabled(&active));
                const bool enabled = !enabledKnown || active != VARIANT_FALSE;
                const std::wstring state = !enabledKnown ? L"Состояние неизвестно" : enabled ? L"Включено" : L"Отключено";
                ITaskDefinition* defRaw = nullptr;
                hr = task->get_Definition(&defRaw);
                const ComPtr<ITaskDefinition> def(defRaw);
                if (FAILED(hr) || !def) { AddFinding(ctx.rows, AuditRisk::Unknown, name, state, L"—", source, L"Определение задачи недоступно."); continue; }
                IPrincipal* principalRaw = nullptr;
                def->get_Principal(&principalRaw);
                const ComPtr<IPrincipal> principal(principalRaw);
                std::wstring account;
                TASK_RUNLEVEL_TYPE runLevel = TASK_RUNLEVEL_LUA;
                bool levelKnown = false;
                if (principal) {
                    BSTR userRaw = nullptr; principal->get_UserId(&userRaw);
                    const Bstr user(userRaw);
                    if (user) account = user.get();
                    if (account.empty()) {
                        BSTR groupRaw = nullptr; principal->get_GroupId(&groupRaw);
                        const Bstr group(groupRaw); if (group) account = group.get();
                    }
                    levelKnown = SUCCEEDED(principal->get_RunLevel(&runLevel));
                }
                const bool privileged = SameName(account, L"S-1-5-18") || SameName(account, L"SYSTEM") ||
                    SameName(account, L"NT AUTHORITY\\SYSTEM") || (levelKnown && runLevel == TASK_RUNLEVEL_HIGHEST);
                const std::wstring note = L"Учётка: " + (account.empty() ? std::wstring(L"Нет данных") : account) +
                    L"\r\nУровень запуска: " + (!levelKnown ? L"Нет данных" : runLevel == TASK_RUNLEVEL_HIGHEST ? L"Наивысший доступный" : L"Обычный");
                IActionCollection* actionsRaw = nullptr;
                hr = def->get_Actions(&actionsRaw);
                const ComPtr<IActionCollection> actions(actionsRaw);
                LONG actionCount = 0;
                if (FAILED(hr) || !actions || FAILED(actions->get_Count(&actionCount)) || actionCount <= 0) {
                    AddFinding(ctx.rows, AuditRisk::Unknown, name, state, L"—", source, note + L"\r\nДействия недоступны."); continue;
                }
                if (actionCount > 64) StartupProblem(ctx, source, name + L": показаны только первые 64 действия.");
                for (LONG j = 1; j <= actionCount && j <= 64; ++j) {
                    IAction* actionRaw = nullptr;
                    hr = actions->get_Item(j, &actionRaw);
                    const ComPtr<IAction> action(actionRaw);
                    TASK_ACTION_TYPE type{};
                    const auto label = actionCount > 1 ? name + L" [" + std::to_wstring(j) + L"]" : name;
                    if (FAILED(hr) || !action || FAILED(action->get_Type(&type))) {
                        AddFinding(ctx.rows, AuditRisk::Unknown, label, state, L"—", source, note + L"\r\nТип действия недоступен."); continue;
                    }
                    if (type != TASK_ACTION_EXEC) {
                        AddFinding(ctx.rows, AuditRisk::Info, label, state, type == TASK_ACTION_COM_HANDLER ? L"COM-обработчик" : L"Иное действие",
                            source, note + L"\r\nНе исполняемое действие; цель отдельно не анализируется."); continue;
                    }
                    IExecAction* execRaw = nullptr;
                    hr = action->QueryInterface(__uuidof(IExecAction), reinterpret_cast<void**>(&execRaw));
                    const ComPtr<IExecAction> exec(execRaw);
                    if (FAILED(hr) || !exec) { AddFinding(ctx.rows, AuditRisk::Unknown, label, state, L"—", source, note); continue; }
                    BSTR exeRaw = nullptr, argsRaw = nullptr;
                    hr = exec->get_Path(&exeRaw);
                    const Bstr exe(exeRaw);
                    const HRESULT argsHr = exec->get_Arguments(&argsRaw);
                    const Bstr args(argsRaw);
                    if (FAILED(hr) || !exe || !*exe) { AddFinding(ctx.rows, AuditRisk::Unknown, label, state, L"—", source, note + L"\r\nПуть отсутствует."); continue; }
                    LaunchTarget target; target.path = exe.get();
                    if (SUCCEEDED(argsHr) && args) target.arguments = args.get();
                    AddLaunch(ctx, label, source, state, target, enabled, privileged, false,
                        note + (FAILED(argsHr) ? L"\r\nАргументы недоступны." : L""));
                }
            }
        }
        ITaskFolderCollection* childrenRaw = nullptr;
        hr = folder->GetFolders(0, &childrenRaw);
        const ComPtr<ITaskFolderCollection> children(childrenRaw);
        LONG count = 0;
        if (FAILED(hr) || !children || FAILED(children->get_Count(&count))) { StartupProblem(ctx, source, scope + L": подпапки недоступны."); return; }
        for (LONG i = 1; i <= count && folders < 500 && tasks < 5000; ++i) {
            if (depth == 32) { StartupProblem(ctx, source, scope + L": достигнут предел глубины."); break; }
            VariantValue index; index.data.vt = VT_I4; index.data.lVal = i;
            ITaskFolder* childRaw = nullptr;
            hr = children->get_Item(index.data, &childRaw);
            const ComPtr<ITaskFolder> child(childRaw);
            if (FAILED(hr) || !child) StartupProblem(ctx, source, scope + L": подпапка недоступна.");
            else AuditTaskFolder(ctx, child.get(), depth + 1, folders, tasks);
        }
    }
#endif

    void AuditScheduledTasks(StartupContext& ctx)
    {
#ifdef _MSC_VER
        ITaskService* raw = nullptr;
        HRESULT hr = CoCreateInstance(__uuidof(TaskScheduler), nullptr, CLSCTX_INPROC_SERVER, __uuidof(ITaskService), reinterpret_cast<void**>(&raw));
        const ComPtr<ITaskService> service(raw);
        if (FAILED(hr) || !service) { StartupProblem(ctx, L"Планировщик", HResultText(hr)); return; }
        VariantValue empty;
        hr = service->Connect(empty.data, empty.data, empty.data, empty.data);
        if (FAILED(hr)) { StartupProblem(ctx, L"Планировщик", HResultText(hr)); return; }
        const Bstr rootName(SysAllocString(L"\\"));
        if (!rootName) { StartupProblem(ctx, L"Планировщик", L"Не удалось выделить память."); return; }
        ITaskFolder* rootRaw = nullptr;
        hr = service->GetFolder(rootName.get(), &rootRaw);
        const ComPtr<ITaskFolder> root(rootRaw);
        if (FAILED(hr) || !root) { StartupProblem(ctx, L"Планировщик", HResultText(hr)); return; }
        unsigned folders = 0, tasks = 0;
        AuditTaskFolder(ctx, root.get(), 0, folders, tasks);
        if (folders >= 500 || tasks >= 5000) StartupProblem(ctx, L"Планировщик", L"Достигнут предел перечисления (500 папок / 5000 задач).");
#else
        StartupProblem(ctx, L"Планировщик", L"Модуль планировщика предназначен для сборки MSVC.");
#endif
    }

    Findings CollectStartup(const RuleConfig& config)
    {
        StartupContext ctx{ config, {}, {}, 0, false };
        AuditRunRegistry(ctx);
        AuditStartupServices(ctx);
        ComSession com;
        if (SUCCEEDED(com.hr)) {
            AuditStartupFolder(ctx, CSIDL_STARTUP, L"Папка / текущий пользователь", true);
            AuditStartupFolder(ctx, CSIDL_COMMON_STARTUP, L"Папка / все пользователи", false);
            AuditScheduledTasks(ctx);
        }
        else StartupProblem(ctx, L"Папки и планировщик", L"COM недоступен: " + HResultText(com.hr));
        if (ctx.signatureLimit) StartupProblem(ctx, L"Подписи", L"Достигнут предел проверки встроенных подписей (160 уникальных файлов).");
        if (!config.error.empty()) StartupProblem(ctx, L"Правила ПО", L"Использован встроенный список: " + config.error);
        SortFindings(ctx.rows);
        return ctx.rows;
    }

    struct AuditResult {
        ScanResult admins;
        RemoteResult remote;
        NetworkResult network;
        Findings antivirus, software, startup;
    };

    AuditResult CollectAudit(const RuleConfig& config)
    {
        AuditResult result;
        result.admins = CollectAdministrators();
        ScanRemoteRegistry(result.remote);
        ScanRemoteProcesses(result.remote);
        ScanRemoteServices(result.remote);
        result.network = CollectNetworkResources();
        result.antivirus = CollectAntivirus();
        result.software = CollectSoftware(config);
        try { result.startup = CollectStartup(config); }
        catch (const std::exception&) {
            AddFinding(result.startup, AuditRisk::Unknown, L"Проверка неполная", L"—", L"—",
                L"Автозагрузка", L"Ошибка нового модуля. Остальные результаты сохранены.");
        }
        return result;
    }

    struct App {
        HWND heading = nullptr;
        HWND button = nullptr;
        HWND summary = nullptr;
        HWND list = nullptr;
        HWND note = nullptr;
        HWND tabs = nullptr;
        HWND remoteList = nullptr;
        HWND networkList = nullptr;
        HWND antivirusList = nullptr;
        HWND softwareList = nullptr;
        HWND softwareMatches = nullptr;
        HWND softwareInventory = nullptr;
        HWND softwareIssues = nullptr;
        HWND softwareViewNote = nullptr;
        HWND startupList = nullptr, startupMatches = nullptr, startupInventory = nullptr, startupIssues = nullptr;
        HWND startupSource = nullptr, startupViewNote = nullptr;
        SoftwareView startupView = SoftwareView::Matches;
        bool startupReady = false;
        HWND ruleList = nullptr, ruleStatus = nullptr;
        HWND ruleLabels[5]{}, ruleFields[5]{}, ruleButtons[5]{};
        RuleConfig ruleConfig;
        SoftwareView softwareView = SoftwareView::Matches;
        bool softwareReady = false;
        bool elevated = false;
        std::wstring adminSummary = L"Нажмите «Проверить этот ПК», чтобы собрать данные.";
        std::wstring remoteSummary = adminSummary;
        std::wstring networkSummary = adminSummary;
        std::wstring antivirusSummary = adminSummary;
        std::wstring softwareSummary = adminSummary;
        std::wstring startupSummary = adminSummary;
        HFONT headingFont = nullptr;
        std::future<AuditResult> pending;
        RemoteResult remote;
        NetworkResult network;
        Findings antivirus, software, startup;

        ~App() { if (headingFont) DeleteObject(headingFont); }
    };

    bool IsElevated()
    {
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
        TOKEN_ELEVATION elevation{};
        DWORD returned = 0;
        const BOOL success = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &returned);
        CloseHandle(token);
        return success && elevation.TokenIsElevated;
    }

    template<size_t Count>
    bool SetListColumns(HWND list, const wchar_t* const (&labels)[Count], const int(&widths)[Count])
    {
        ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
        for (size_t i = 0; i < Count; ++i) {
            LVCOLUMNW column{};
            column.mask = LVCF_TEXT | LVCF_WIDTH;
            column.pszText = const_cast<LPWSTR>(labels[i]);
            column.cx = widths[i];
            if (SendMessageW(list, LVM_INSERTCOLUMNW, i, reinterpret_cast<LPARAM>(&column)) == -1) return false;
        }
        return true;
    }

    std::wstring RuleConfigSummary(const App& app);
    void FillRulesList(App& app);

    bool CreateControls(HWND window, App& app)
    {
        const auto instance = reinterpret_cast<HINSTANCE>(GetWindowLongPtrW(window, GWLP_HINSTANCE));
        app.heading = CreateWindowW(L"STATIC", L"Аудит рабочего ПК", WS_CHILD | WS_VISIBLE,
            0, 0, 0, 0, window, nullptr, instance, nullptr);
        app.button = CreateWindowW(L"BUTTON", L"Проверить этот ПК", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
            0, 0, 0, 0, window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(ScanButton)), instance, nullptr);
        app.summary = CreateWindowW(L"STATIC", L"Нажмите «Проверить этот ПК», чтобы собрать данные.", WS_CHILD | WS_VISIBLE,
            0, 0, 0, 0, window, nullptr, instance, nullptr);
        app.tabs = CreateWindowW(WC_TABCONTROLW, L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_CLIPSIBLINGS,
            0, 0, 0, 0, window, nullptr, instance, nullptr);
        app.list = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_CLIPSIBLINGS | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER,
            0, 0, 0, 0, window, nullptr, instance, nullptr);
        app.remoteList = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
            WS_CHILD | WS_TABSTOP | WS_CLIPSIBLINGS | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER,
            0, 0, 0, 0, window, nullptr, instance, nullptr);
        app.networkList = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
            WS_CHILD | WS_TABSTOP | WS_CLIPSIBLINGS | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER,
            0, 0, 0, 0, window, nullptr, instance, nullptr);
        app.antivirusList = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
            WS_CHILD | WS_TABSTOP | WS_CLIPSIBLINGS | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER,
            0, 0, 0, 0, window, nullptr, instance, nullptr);
        app.softwareList = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
            WS_CHILD | WS_TABSTOP | WS_CLIPSIBLINGS | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER,
            0, 0, 0, 0, window, nullptr, instance, nullptr);
        const auto makeViewButton = [&](const wchar_t* caption, int id) {
            return CreateWindowW(L"BUTTON", caption, WS_CHILD | WS_TABSTOP | WS_CLIPSIBLINGS | BS_RADIOBUTTON | BS_PUSHLIKE,
                0, 0, 0, 0, window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance, nullptr);
            };
        app.softwareMatches = makeViewButton(L"Только совпадения", SoftwareMatchesButton);
        app.softwareInventory = makeViewButton(L"Весь список ПО", SoftwareInventoryButton);
        app.softwareIssues = makeViewButton(L"Ошибки сбора", SoftwareIssuesButton);
        app.softwareViewNote = CreateWindowW(L"STATIC", L"Данные появятся после проверки.", WS_CHILD | WS_CLIPSIBLINGS | SS_LEFT,
            0, 0, 0, 0, window, nullptr, instance, nullptr);
        app.startupList = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
            WS_CHILD | WS_TABSTOP | WS_CLIPSIBLINGS | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER,
            0, 0, 0, 0, window, nullptr, instance, nullptr);
        app.startupMatches = makeViewButton(L"Требуют проверки", StartupMatchesButton);
        app.startupInventory = makeViewButton(L"Все записи", StartupInventoryButton);
        app.startupIssues = makeViewButton(L"Нет данных", StartupIssuesButton);
        app.startupSource = CreateWindowW(L"COMBOBOX", L"", WS_CHILD | WS_TABSTOP | WS_CLIPSIBLINGS | CBS_DROPDOWNLIST | WS_VSCROLL,
            0, 0, 0, 0, window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(StartupSourceCombo)), instance, nullptr);
        app.startupViewNote = CreateWindowW(L"STATIC", L"Данные появятся после проверки.", WS_CHILD | WS_CLIPSIBLINGS,
            0, 0, 0, 0, window, nullptr, instance, nullptr);
        if (!app.startupList || !app.startupMatches || !app.startupInventory || !app.startupIssues ||
            !app.startupSource || !app.startupViewNote) return false;
        for (const auto* text : { L"Все источники", L"Автозагрузка", L"Службы", L"Планировщик" }) {
            if (SendMessageW(app.startupSource, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(text)) < 0) return false;
        }
        SendMessageW(app.startupSource, CB_SETCURSEL, 0, 0);
        SendMessageW(app.startupMatches, BM_SETCHECK, BST_CHECKED, 0);
        app.ruleList = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
            WS_CHILD | WS_TABSTOP | WS_CLIPSIBLINGS | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER,
            0, 0, 0, 0, window, nullptr, instance, nullptr);
        app.ruleStatus = CreateWindowW(L"STATIC", L"Шаблоны через |. Выберите строку для редактирования.", WS_CHILD | WS_CLIPSIBLINGS,
            0, 0, 0, 0, window, nullptr, instance, nullptr);
        const wchar_t* fieldLabels[] = { L"Имя правила", L"Названия (через |)", L"Режим названия", L"EXE (через |)", L"Причина" };
        const WPARAM fieldLimits[] = { 120, 1024, 0, 1024, 512 };
        for (size_t i = 0; i < 5; ++i) {
            app.ruleLabels[i] = CreateWindowW(L"STATIC", fieldLabels[i], WS_CHILD | WS_CLIPSIBLINGS,
                0, 0, 0, 0, window, nullptr, instance, nullptr);
            if (i == 2) {
                app.ruleFields[i] = CreateWindowW(L"COMBOBOX", L"", WS_CHILD | WS_TABSTOP | WS_CLIPSIBLINGS |
                    CBS_DROPDOWNLIST | WS_VSCROLL, 0, 0, 0, 0, window, nullptr, instance, nullptr);
                if (!app.ruleFields[i]) return false;
                for (int mode = 0; mode < 3; ++mode) {
                    if (SendMessageW(app.ruleFields[i], CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(MatchModeLabel(static_cast<NameMatch>(mode)))) < 0) return false;
                }
                SendMessageW(app.ruleFields[i], CB_SETCURSEL, 0, 0);
            }
            else {
                app.ruleFields[i] = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_TABSTOP | WS_CLIPSIBLINGS |
                    ES_AUTOHSCROLL, 0, 0, 0, 0, window, nullptr, instance, nullptr);
                if (!app.ruleFields[i]) return false;
                SendMessageW(app.ruleFields[i], EM_SETLIMITTEXT, fieldLimits[i], 0);
            }
            if (!app.ruleLabels[i]) return false;
        }
        const wchar_t* commands[] = { L"Добавить", L"Изменить", L"Удалить", L"Очистить поля", L"Сбросить список" };
        const int ids[] = { RuleAddButton, RuleEditButton, RuleDeleteButton, RuleClearButton, RuleResetButton };
        for (size_t i = 0; i < 5; ++i) {
            app.ruleButtons[i] = CreateWindowW(L"BUTTON", commands[i], WS_CHILD | WS_TABSTOP | WS_CLIPSIBLINGS | BS_PUSHBUTTON,
                0, 0, 0, 0, window, reinterpret_cast<HMENU>(static_cast<INT_PTR>(ids[i])), instance, nullptr);
            if (!app.ruleButtons[i]) return false;
        }
        if (!app.ruleList || !app.ruleStatus) return false;
        app.elevated = IsElevated();
        app.note = CreateWindowW(L"STATIC", app.elevated
            ? L"«Пароль не обязателен» — флаг учётки. Фактический пароль не проверяется."
            : L"Запущено без повышения прав. При ограничениях запустите от имени администратора.",
            WS_CHILD | WS_VISIBLE, 0, 0, 0, 0, window, nullptr, instance, nullptr);
        if (!app.heading || !app.button || !app.summary || !app.list || !app.note || !app.tabs || !app.remoteList || !app.networkList || !app.antivirusList || !app.softwareList ||
            !app.softwareMatches || !app.softwareInventory || !app.softwareIssues || !app.softwareViewNote) return false;
        SendMessageW(app.softwareMatches, BM_SETCHECK, BST_CHECKED, 0);

        const auto font = reinterpret_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
        for (HWND control : {app.heading, app.button, app.summary, app.list, app.remoteList, app.networkList, app.antivirusList, app.softwareList, app.softwareMatches, app.softwareInventory, app.softwareIssues, app.softwareViewNote, app.tabs, app.note}) {
            SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        }
        for (HWND control : {app.startupList, app.startupMatches, app.startupInventory, app.startupIssues, app.startupSource, app.startupViewNote})
            SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        for (HWND control : {app.ruleList, app.ruleStatus}) SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        for (size_t i = 0; i < 5; ++i) {
            for (HWND control : {app.ruleLabels[i], app.ruleFields[i], app.ruleButtons[i]})
                SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(font), TRUE);
        }
        LOGFONTW spec{};
        if (GetObjectW(font, sizeof(spec), &spec)) {
            spec.lfHeight = MulDiv(spec.lfHeight, 17, 10);
            spec.lfWeight = FW_SEMIBOLD;
            app.headingFont = CreateFontIndirectW(&spec);
            if (app.headingFont) SendMessageW(app.heading, WM_SETFONT, reinterpret_cast<WPARAM>(app.headingFont), TRUE);
        }

        const wchar_t* tabs[] = { L"Администраторы", L"Удалённый доступ", L"Сетевые ресурсы", L"Антивирусы", L"Нежелательное ПО", L"Правила ПО", L"Автозагрузка" };
        for (size_t i = 0; i < ARRAYSIZE(tabs); ++i) {
            TCITEMW tab{};
            tab.mask = TCIF_TEXT;
            tab.pszText = const_cast<LPWSTR>(tabs[i]);
            if (SendMessageW(app.tabs, TCM_INSERTITEMW, i, reinterpret_cast<LPARAM>(&tab)) == -1) return false;
        }
        TabCtrl_SetCurSel(app.tabs, 0);
        const wchar_t* labels[] = { L"Учётка или группа", L"Тип", L"Состояние", L"Требование пароля", L"SID" };
        const int widths[] = { 235, 135, 160, 145, 300 };
        const wchar_t* remoteLabels[] = { L"Программа", L"Установлена", L"Работает", L"Автозапуск", L"Признаки и источники" };
        const int remoteWidths[] = { 185, 110, 110, 115, 460 };
        const wchar_t* networkLabels[] = { L"Направление", L"Тип", L"Ресурс", L"Путь, сервер или порт", L"Статус" };
        const int networkWidths[] = { 110, 145, 190, 265, 220 };
        const wchar_t* avLabels[] = { L"Оценка", L"Антивирус / проверка", L"Состояние", L"Дата / сведения", L"Источник" };
        const int avWidths[] = { 95, 220, 300, 215, 170 };
        const wchar_t* softLabels[] = { L"Оценка", L"Программа", L"Версия / признак", L"Издатель / файл", L"Источник" };
        const int softWidths[] = { 95, 260, 150, 225, 265 };
        const wchar_t* ruleColumns[] = { L"Имя правила", L"Названия", L"Режим", L"EXE", L"Причина" };
        const int ruleWidths[] = { 160, 240, 125, 230, 245 };
        const wchar_t* startupLabels[] = { L"Оценка", L"Запись", L"Состояние", L"Файл / действие", L"Источник" };
        const int startupWidths[] = { 95, 230, 160, 330, 220 };
        const bool okay = SetListColumns(app.list, labels, widths) && SetListColumns(app.remoteList, remoteLabels, remoteWidths)
            && SetListColumns(app.networkList, networkLabels, networkWidths)
            && SetListColumns(app.antivirusList, avLabels, avWidths) && SetListColumns(app.softwareList, softLabels, softWidths)
            && SetListColumns(app.ruleList, ruleColumns, ruleWidths)
            && SetListColumns(app.startupList, startupLabels, startupWidths);
        if (okay) FillRulesList(app);
        return okay;
    }

    void Layout(HWND window, const App& app)
    {
        RECT client{};
        GetClientRect(window, &client);
        const int width = client.right;
        const int height = client.bottom;
        MoveWindow(app.heading, 20, 17, (std::max)(1, width - 240), 30, TRUE);
        MoveWindow(app.button, width - 195, 15, 175, 34, TRUE);
        MoveWindow(app.summary, 20, 62, (std::max)(1, width - 40), 45, TRUE);
        const int tabWidth = (std::max)(1, width - 40);
        const int tabHeight = (std::max)(1, height - 157);
        MoveWindow(app.tabs, 20, 109, tabWidth, tabHeight, TRUE);
        RECT panel{ 0, 0, tabWidth, tabHeight };
        TabCtrl_AdjustRect(app.tabs, FALSE, &panel);
        for (HWND list : {app.list, app.remoteList, app.networkList, app.antivirusList, app.softwareList, app.startupList}) {
            const LONG offset = (list == app.softwareList || list == app.startupList) ? 55L : 0L;
            SetWindowPos(list, HWND_TOP, 20 + panel.left, 109 + panel.top + offset,
                (std::max)(1L, panel.right - panel.left), (std::max)(1L, panel.bottom - panel.top - offset), SWP_NOACTIVATE);
        }
        const int left = 20 + panel.left + 4;
        const int top = 109 + panel.top + 3;
        SetWindowPos(app.softwareMatches, HWND_TOP, left, top, 170, 25, SWP_NOACTIVATE);
        SetWindowPos(app.softwareInventory, HWND_TOP, left + 176, top, 155, 25, SWP_NOACTIVATE);
        SetWindowPos(app.softwareIssues, HWND_TOP, left + 337, top, 135, 25, SWP_NOACTIVATE);
        SetWindowPos(app.softwareViewNote, HWND_TOP, left, top + 29, (std::max)(1L, panel.right - panel.left - 8), 21, SWP_NOACTIVATE);
        SetWindowPos(app.startupMatches, HWND_TOP, left, top, 152, 25, SWP_NOACTIVATE);
        SetWindowPos(app.startupInventory, HWND_TOP, left + 158, top, 105, 25, SWP_NOACTIVATE);
        SetWindowPos(app.startupIssues, HWND_TOP, left + 269, top, 100, 25, SWP_NOACTIVATE);
        SetWindowPos(app.startupSource, HWND_TOP, left + 375, top, 190, 130, SWP_NOACTIVATE);
        SetWindowPos(app.startupViewNote, HWND_TOP, left, top + 29, (std::max)(1L, panel.right - panel.left - 8), 21, SWP_NOACTIVATE);
        const int panelWidth = (std::max)(1L, panel.right - panel.left - 8);
        const int rulesHeight = (std::max)(1L, panel.bottom - panel.top - 177);
        SetWindowPos(app.ruleList, HWND_TOP, left, top, panelWidth, rulesHeight, SWP_NOACTIVATE);
        const int formTop = top + rulesHeight + 4;
        for (size_t i = 0; i < 5; ++i) {
            const int y = formTop + static_cast<int>(i) * 23;
            SetWindowPos(app.ruleLabels[i], HWND_TOP, left, y + 3, 132, 20, SWP_NOACTIVATE);
            SetWindowPos(app.ruleFields[i], HWND_TOP, left + 136, y, (std::max)(1, panelWidth - 136), i == 2 ? 140 : 22, SWP_NOACTIVATE);
        }
        const int buttonWidths[] = { 90, 90, 90, 123, 125 };
        int x = left;
        for (size_t i = 0; i < 5; ++i) {
            SetWindowPos(app.ruleButtons[i], HWND_TOP, x, formTop + 116, buttonWidths[i], 25, SWP_NOACTIVATE);
            x += buttonWidths[i] + 4;
        }
        SetWindowPos(app.ruleStatus, HWND_TOP, left, formTop + 145, panelWidth, 22, SWP_NOACTIVATE);
        // Combo must be above later siblings when its list is open.
        SetWindowPos(app.ruleFields[2], HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        MoveWindow(app.note, 20, height - 36, (std::max)(1, width - 40), 32, TRUE);
    }

    std::wstring JoinText(const std::vector<std::wstring>& values, const wchar_t* separator)
    {
        std::wstring joined;
        for (const auto& value : values) {
            if (!joined.empty()) joined += separator;
            joined += value;
        }
        return joined;
    }

    bool AddRow(HWND list, const std::vector<std::wstring>& fields, LPARAM marker)
    {
        if (fields.empty()) return false;
        LVITEMW item{};
        item.mask = LVIF_TEXT | LVIF_PARAM;
        item.iItem = ListView_GetItemCount(list);
        item.pszText = const_cast<LPWSTR>(fields.front().c_str());
        item.lParam = marker;
        const auto index = static_cast<int>(SendMessageW(list, LVM_INSERTITEMW, 0, reinterpret_cast<LPARAM>(&item)));
        if (index < 0) return false;
        for (size_t i = 1; i < fields.size(); ++i) {
            LVITEMW cell{};
            cell.iSubItem = static_cast<int>(i);
            cell.pszText = const_cast<LPWSTR>(fields[i].c_str());
            if (!SendMessageW(list, LVM_SETITEMTEXTW, index, reinterpret_cast<LPARAM>(&cell))) {
                ListView_DeleteItem(list, index);
                return false;
            }
        }
        return true;
    }

    std::wstring ShowAdmins(HWND list, const ScanResult& result)
    {
        unsigned flagged = 0, unknown = 0;
        for (const auto& account : result.accounts) {
            flagged += account.review ? 1U : 0U;
            unknown += account.unknown ? 1U : 0U;
            if (!AddRow(list, { account.name, account.type, account.state, account.password, account.sid }, account.review ? 1 : 0)) {
                return L"Не удалось вывести все строки. Повторите проверку.";
            }
        }
        if (!result.error.empty()) return L"Список получен не полностью. " + result.error;
        return L"Прямых участников: " + std::to_wstring(result.accounts.size())
            + L"   |   Пароль не обязателен у активных: " + std::to_wstring(flagged)
            + L"   |   Требуют отдельной проверки: " + std::to_wstring(unknown);
    }

    std::wstring ShowRemote(HWND list, const RemoteResult& result)
    {
        unsigned found = 0, running = 0, startup = 0;
        const bool incomplete = !result.installationComplete || !result.processesComplete ||
            !result.servicesComplete || !result.startupComplete || !result.issues.empty();
        for (size_t i = 0; i < RemoteCount; ++i) {
            const auto& product = result.products[i];
            if (!product.Found()) continue;
            ++found;
            running += product.running ? 1U : 0U;
            startup += product.startup || product.once ? 1U : 0U;
            std::wstring autoText = L"Не найден";
            if (product.startup) autoText = product.once ? L"Да + RunOnce" : L"Да";
            else if (product.once) autoText = L"RunOnce";
            else if (!result.startupComplete || !result.servicesComplete || product.startupUnknown) autoText = L"Нет данных";
            const wchar_t* installed = product.installed ? L"Да" : (result.installationComplete ? L"Не найдено" : L"Нет данных");
            const wchar_t* active = product.running ? L"Да" :
                (result.processesComplete && result.servicesComplete ? L"Не найдено" : L"Нет данных");
            if (!AddRow(list, { RemoteProducts[i].name, installed, active, autoText, JoinText(product.sources, L"  |  ") },
                static_cast<LPARAM>(i + 1))) return L"Не удалось вывести все строки. Повторите проверку.";
        }
        if (!result.issues.empty() && !AddRow(list, { L"Диагностика", L"—", L"—", L"—", JoinText(result.issues, L"  |  ") }, -1)) {
            return L"Часть источников недоступна. Не удалось показать подробности ошибок.";
        }
        if (!found && !incomplete) return L"Известное ПО удалённого доступа в проверенных источниках не найдено.";
        return L"Обнаружено: " + std::to_wstring(found) + L"   |   Работает: " + std::to_wstring(running)
            + L"   |   Запуск настроен: " + std::to_wstring(startup)
            + (incomplete ? L"   |   Проверка неполная" : L"");
    }

    const wchar_t* ResourceKindLabel(ResourceKind kind)
    {
        switch (kind) {
        case ResourceKind::FolderShare: return L"Общая папка";
        case ResourceKind::PrinterShare: return L"Общий принтер";
        case ResourceKind::SystemShare: return L"Служебный SMB";
        case ResourceKind::ConnectedDisk: return L"Сетевой ресурс";
        case ResourceKind::RememberedDisk: return L"Сохранённый диск";
        case ResourceKind::PrinterConnection: return L"Принтер сервера";
        case ResourceKind::LocalNetworkPrinter: return L"Сетевой порт печати";
        }
        return L"";
    }

    std::wstring ShowNetwork(HWND list, const NetworkResult& result)
    {
        unsigned outgoing = 0, incoming = 0, system = 0, review = 0, aclUnknown = 0;
        for (size_t i = 0; i < result.resources.size(); ++i) {
            const auto& row = result.resources[i];
            const bool shared = row.kind == ResourceKind::FolderShare || row.kind == ResourceKind::PrinterShare ||
                row.kind == ResourceKind::SystemShare;
            if (row.kind == ResourceKind::SystemShare) ++system;
            else if (shared) ++outgoing;
            else ++incoming;
            if (row.review) ++review;
            if (row.status == L"ACL недоступен") ++aclUnknown;
            if (!AddRow(list, { shared ? L"ПК раздаёт" : L"ПК использует", ResourceKindLabel(row.kind),
                              row.name, row.target, row.status }, static_cast<LPARAM>(i + 1))) {
                return L"Не удалось вывести все строки. Повторите проверку.";
            }
        }
        if (!result.issues.empty() && !AddRow(list, { L"Диагностика", L"Неполная проверка",
                L"Открыть подробности", L"—", JoinText(result.issues, L"  |  ") }, -1)) {
            return L"Часть источников недоступна. Не удалось показать подробности ошибок.";
        }
        std::wstring summary = L"Раздаёт: " + std::to_wstring(outgoing) + L" (служебных: " + std::to_wstring(system) +
            L")   |   Использует: " + std::to_wstring(incoming) + L"   |   Проверить ACL: " + std::to_wstring(review);
        if (aclUnknown) summary += L"   |   ACL недоступен: " + std::to_wstring(aclUnknown);
        if (!result.issues.empty()) summary += L"   |   Данные неполные";
        return summary + L"\r\nСеанс: " + result.user;
    }

    void ShowNetworkDetails(HWND window, const App& app, int index)
    {
        if (index < 0) return;
        LVITEMW item{};
        item.iItem = index;
        item.mask = LVIF_PARAM;
        if (!SendMessageW(app.networkList, LVM_GETITEMW, 0, reinterpret_cast<LPARAM>(&item))) return;
        if (item.lParam == -1) {
            const auto details = JoinText(app.network.issues, L"\r\n");
            MessageBoxW(window, details.c_str(), L"Диагностика проверки", MB_ICONINFORMATION);
        }
        else if (item.lParam > 0 && static_cast<size_t>(item.lParam) <= app.network.resources.size()) {
            const auto& row = app.network.resources[static_cast<size_t>(item.lParam - 1)];
            MessageBoxW(window, row.details.c_str(), row.name.c_str(), MB_ICONINFORMATION);
        }
    }

    std::wstring ShowFindings(HWND list, const Findings& rows)
    {
        unsigned critical = 0, review = 0, unknown = 0;
        for (size_t i = 0; i < rows.size(); ++i) {
            const auto& row = rows[i];
            critical += row.risk == AuditRisk::Critical ? 1U : 0U;
            review += row.risk == AuditRisk::Review ? 1U : 0U;
            unknown += row.risk == AuditRisk::Unknown ? 1U : 0U;
            if (!AddRow(list, { RiskLabel(row.risk), row.name, row.value, row.extra, row.source },
                static_cast<LPARAM>(i + 1))) return L"Не удалось вывести все строки. Повторите проверку.";
        }
        std::wstring summary;
        if (critical) summary = L"Требуется вмешательство";
        else if (review) summary = L"Требуется проверка";
        else if (unknown) summary = L"Проверка неполная";
        else summary = L"В проверенных источниках предупреждений нет";
        summary += L"   |   Критично: " + std::to_wstring(critical) + L"   |   Проверить: " + std::to_wstring(review)
            + L"   |   Нет данных: " + std::to_wstring(unknown);
        return summary;
    }

    std::wstring SummarizeSoftware(const Findings& rows)
    {
        unsigned critical = 0, review = 0, unknown = 0, installed = 0;
        for (const auto& row : rows) {
            critical += row.risk == AuditRisk::Critical ? 1U : 0U;
            review += row.risk == AuditRisk::Review ? 1U : 0U;
            unknown += row.risk == AuditRisk::Unknown ? 1U : 0U;
            if (row.risk != AuditRisk::Unknown && row.source.find(L" / Uninstall") != std::wstring::npos) ++installed;
        }
        std::wstring summary;
        if (critical) summary = L"Требуется вмешательство";
        else if (review) summary = L"Требуется проверка совпадений";
        else if (unknown) summary = L"Совпадений не найдено, но проверка неполная";
        else summary = L"Совпадений со списком контроля не найдено";
        return summary + L"   |   Совпадения: " + std::to_wstring(critical + review)
            + L"   |   Ошибки сбора: " + std::to_wstring(unknown) + L"\r\nЗаписей установки проверено: "
            + std::to_wstring(installed);
    }

    void ClearRuleForm(App& app)
    {
        for (size_t i = 0; i < 5; ++i) if (i != 2) SetWindowTextW(app.ruleFields[i], L"");
        SendMessageW(app.ruleFields[2], CB_SETCURSEL, 0, 0);
    }

    std::wstring RuleConfigSummary(const App& app)
    {
        const auto& config = app.ruleConfig;
        std::wstring text = L"Правил: " + std::to_wstring(config.rules.size()) + L"   |   " +
            (config.custom ? L"Пользовательский список" : L"Встроенный список");
        if (!config.error.empty()) return text + L"   |   Ошибка загрузки: " + config.error;
        if (config.rules.empty()) text += L"   |   Проверка совпадений отключена";
        return text;
    }

    void FillRulesList(App& app)
    {
        ListView_DeleteAllItems(app.ruleList);
        for (size_t i = 0; i < app.ruleConfig.rules.size(); ++i) {
            const auto& r = app.ruleConfig.rules[i];
            if (!AddRow(app.ruleList, { r.name, r.labels, MatchModeLabel(r.mode), r.executables, r.reason },
                static_cast<LPARAM>(i + 1))) {
                SetWindowTextW(app.ruleStatus, L"Не удалось показать все правила."); break;
            }
        }
        ClearRuleForm(app);
    }

    int SelectedRule(const App& app)
    {
        const int row = ListView_GetNextItem(app.ruleList, -1, LVNI_SELECTED);
        if (row < 0) return -1;
        LVITEMW item{};
        item.mask = LVIF_PARAM; item.iItem = row;
        if (!SendMessageW(app.ruleList, LVM_GETITEMW, 0, reinterpret_cast<LPARAM>(&item)) ||
            item.lParam <= 0 || static_cast<size_t>(item.lParam) > app.ruleConfig.rules.size()) return -1;
        return static_cast<int>(item.lParam - 1);
    }

    void ShowSelectedRule(App& app)
    {
        const int index = SelectedRule(app);
        if (index < 0) return;
        const auto& r = app.ruleConfig.rules[static_cast<size_t>(index)];
        SetWindowTextW(app.ruleFields[0], r.name.c_str());
        SetWindowTextW(app.ruleFields[1], r.labels.c_str());
        SendMessageW(app.ruleFields[2], CB_SETCURSEL, static_cast<WPARAM>(r.mode), 0);
        SetWindowTextW(app.ruleFields[3], r.executables.c_str());
        SetWindowTextW(app.ruleFields[4], r.reason.c_str());
    }

    std::wstring ReadEdit(HWND edit)
    {
        const int length = GetWindowTextLengthW(edit);
        if (length <= 0) return {};
        std::vector<wchar_t> text(static_cast<size_t>(length) + 1);
        GetWindowTextW(edit, text.data(), length + 1);
        return text.data();
    }

    void RefreshSoftwareView(App& app);
    void RefreshStartupView(App& app);
    void SwitchTab(App& app);

    void ChangeRules(HWND window, App& app, int command)
    {
        if (app.pending.valid()) {
            MessageBoxW(window, L"Дождитесь завершения проверки перед редактированием правил.", L"Правила ПО", MB_ICONINFORMATION);
            return;
        }
        const auto errorBox = [&](const std::wstring& message) {
            MessageBoxW(window, message.c_str(), L"Правила ПО", MB_ICONWARNING);
            };
        auto next = app.ruleConfig.rules;
        const int index = SelectedRule(app);
        if (command == RuleClearButton) {
            ListView_SetItemState(app.ruleList, -1, 0, LVIS_SELECTED | LVIS_FOCUSED);
            ClearRuleForm(app); return;
        }
        if (command == RuleResetButton) {
            if (MessageBoxW(window, L"Заменить текущие правила встроенным списком?", L"Восстановление правил",
                MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDYES) return;
            next = DefaultSoftwareRules;
        }
        else if (command == RuleDeleteButton) {
            if (index < 0) { errorBox(L"Выберите правило в таблице."); return; }
            const auto question = L"Удалить правило «" + next[static_cast<size_t>(index)].name + L"» из списка контроля?";
            if (MessageBoxW(window, question.c_str(), L"Удаление правила", MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDYES) return;
            next.erase(next.begin() + index);
        }
        else {
            if (command == RuleEditButton && index < 0) { errorBox(L"Выберите правило в таблице."); return; }
            if (command == RuleAddButton && next.size() >= MaxRules) { errorBox(L"Достигнут предел в 500 правил."); return; }
            const auto mode = SendMessageW(app.ruleFields[2], CB_GETCURSEL, 0, 0);
            if (mode < 0 || mode > 2) { errorBox(L"Выберите режим поиска."); return; }
            SoftwareRule r{ ReadEdit(app.ruleFields[0]), ReadEdit(app.ruleFields[1]), ReadEdit(app.ruleFields[3]),
                ReadEdit(app.ruleFields[4]), static_cast<NameMatch>(mode) };
            std::wstring error;
            if (!NormalizeRule(r, error)) { errorBox(error); return; }
            for (size_t i = 0; i < next.size(); ++i) {
                if (command == RuleEditButton && static_cast<int>(i) == index) continue;
                if (SameName(next[i].name, r.name)) { errorBox(L"Правило с таким именем уже существует. Выберите его и нажмите «Изменить»."); return; }
            }
            if (command == RuleEditButton) next[static_cast<size_t>(index)] = std::move(r);
            else next.push_back(std::move(r));
        }
        if (!app.ruleConfig.error.empty() && MessageBoxW(window,
            L"Файл правил не удалось прочитать. Записать вместо него текущий список?",
            L"Перезапись файла правил", MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) != IDYES) return;
        if (next.empty() && MessageBoxW(window, L"Список станет пустым. Аудит нежелательного ПО не сможет искать совпадения. Продолжить?",
            L"Пустой список", MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) != IDYES) return;
        std::wstring error;
        if (!WriteRuleConfig(app.ruleConfig.path, next, error)) {
            errorBox(error + L"\r\nИзменения не применены. Проверьте права записи в папку EXE.");
            return;
        }
        app.ruleConfig.rules = std::move(next);
        app.ruleConfig.custom = true;
        app.ruleConfig.error.clear();
        app.software.clear();
        app.softwareReady = false;
        app.softwareSummary = L"Правила изменились. Запустите проверку заново.";
        app.startup.clear();
        app.startupReady = false;
        app.startupSummary = app.softwareSummary;
        RefreshStartupView(app);
        RefreshSoftwareView(app);
        FillRulesList(app);
        SetWindowTextW(app.ruleStatus, L"Сохранено рядом с EXE. Запустите проверку заново.");
        SwitchTab(app);
    }

    void RefreshSoftwareView(App& app)
    {
        ListView_DeleteAllItems(app.softwareList);
        SendMessageW(app.softwareMatches, BM_SETCHECK, app.softwareView == SoftwareView::Matches ? BST_CHECKED : BST_UNCHECKED, 0);
        SendMessageW(app.softwareInventory, BM_SETCHECK, app.softwareView == SoftwareView::Inventory ? BST_CHECKED : BST_UNCHECKED, 0);
        SendMessageW(app.softwareIssues, BM_SETCHECK, app.softwareView == SoftwareView::Issues ? BST_CHECKED : BST_UNCHECKED, 0);
        if (!app.softwareReady) {
            SetWindowTextW(app.softwareViewNote, L"Данные появятся после проверки.");
            return;
        }
        size_t shown = 0;
        for (size_t i = 0; i < app.software.size(); ++i) {
            const auto& row = app.software[i];
            if (!VisibleSoftwareFinding(row, app.softwareView)) continue;
            const auto* label = row.risk == AuditRisk::Info ? L"Нет совпадения" : RiskLabel(row.risk);
            // Use the original index so colors and double-click details remain correct.
            if (!AddRow(app.softwareList, { label, row.name, row.value, row.extra, row.source }, static_cast<LPARAM>(i + 1))) {
                SetWindowTextW(app.softwareViewNote, L"Не удалось вывести все строки. Повторите проверку.");
                return;
            }
            ++shown;
        }
        std::wstring note;
        if (app.softwareView == SoftwareView::Matches)
            note = shown ? L"Совпадений: " + std::to_wstring(shown) + L". Проверьте согласование и происхождение."
            : app.ruleConfig.rules.empty() ? L"Список контроля пуст. Поиск отключён."
            : !app.ruleConfig.error.empty() ? L"Нет совпадений во встроенном списке; файл правил недоступен."
            : L"Совпадений со списком контроля не найдено.";
        else if (app.softwareView == SoftwareView::Inventory)
            note = L"Записей установленного ПО: " + std::to_wstring(shown) + L". «Нет совпадения» не означает «безопасно».";
        else note = shown ? L"Ошибок сбора: " + std::to_wstring(shown) + L". Двойной клик — подробности."
            : L"Ошибок сбора не зарегистрировано.";
        SetWindowTextW(app.softwareViewNote, note.c_str());
    }

    int StartupSourceKind(const std::wstring& source)
    {
        if (source.compare(0, 6, L"Реестр") == 0 || source.compare(0, 5, L"Папка") == 0) return 1;
        if (source == L"Службы") return 2;
        if (source == L"Планировщик") return 3;
        return 0;
    }
    bool VisibleStartup(const Finding& row, SoftwareView view, int source)
    {
        if (source > 0 && StartupSourceKind(row.source) != source) return false;
        return view == SoftwareView::Inventory || VisibleSoftwareRisk(row.risk, view);
    }
    std::wstring SummarizeStartup(const Findings& rows)
    {
        unsigned review = 0, unknown = 0, run = 0, services = 0, tasks = 0;
        for (const auto& row : rows) {
            review += row.risk == AuditRisk::Review || row.risk == AuditRisk::Critical ? 1U : 0U;
            unknown += row.risk == AuditRisk::Unknown ? 1U : 0U;
            if (row.name == L"Проверка неполная") continue;
            switch (StartupSourceKind(row.source)) {
            case 1: ++run; break;
            case 2: ++services; break;
            case 3: ++tasks; break;
            }
        }
        std::wstring summary = review ? L"Требуется проверка" : unknown ? L"Признаки не выявлены, но проверка неполная" : L"Предупреждений в проверенных источниках нет";
        return summary + L"   |   Проверить: " + std::to_wstring(review) + L"   |   Нет данных: " + std::to_wstring(unknown) +
            L"\r\nАвтозагрузка: " + std::to_wstring(run) + L"   |   Службы / DLL: " + std::to_wstring(services) +
            L"   |   Действия задач: " + std::to_wstring(tasks);
    }
    void RefreshStartupView(App& app)
    {
        ListView_DeleteAllItems(app.startupList);
        SendMessageW(app.startupMatches, BM_SETCHECK, app.startupView == SoftwareView::Matches ? BST_CHECKED : BST_UNCHECKED, 0);
        SendMessageW(app.startupInventory, BM_SETCHECK, app.startupView == SoftwareView::Inventory ? BST_CHECKED : BST_UNCHECKED, 0);
        SendMessageW(app.startupIssues, BM_SETCHECK, app.startupView == SoftwareView::Issues ? BST_CHECKED : BST_UNCHECKED, 0);
        if (!app.startupReady) { SetWindowTextW(app.startupViewNote, L"Данные появятся после проверки."); return; }
        const int source = static_cast<int>(SendMessageW(app.startupSource, CB_GETCURSEL, 0, 0));
        size_t count = 0;
        for (size_t i = 0; i < app.startup.size(); ++i) {
            const auto& row = app.startup[i];
            if (!VisibleStartup(row, app.startupView, source)) continue;
            const auto* label = row.risk == AuditRisk::Info ? L"Сведения" : RiskLabel(row.risk);
            if (!AddRow(app.startupList, { label, row.name, row.value, row.extra, row.source }, static_cast<LPARAM>(i + 1))) {
                SetWindowTextW(app.startupViewNote, L"Не удалось показать все строки."); return;
            }
            ++count;
        }
        const auto note = count ? L"Показано записей: " + std::to_wstring(count) : L"Нет записей по выбранному фильтру.";
        SetWindowTextW(app.startupViewNote, note.c_str());
    }

    void ShowFindingDetails(HWND window, HWND list, const Findings& rows, int index)
    {
        if (index < 0) return;
        LVITEMW item{};
        item.iItem = index;
        item.mask = LVIF_PARAM;
        if (!SendMessageW(list, LVM_GETITEMW, 0, reinterpret_cast<LPARAM>(&item)) ||
            item.lParam <= 0 || static_cast<size_t>(item.lParam) > rows.size()) return;
        const auto& row = rows[static_cast<size_t>(item.lParam - 1)];
        auto details = std::wstring(RiskLabel(row.risk)) + L"\r\n" + row.name + L"\r\n" + row.value + L"\r\n" +
            row.extra + L"\r\nИсточник: " + row.source + L"\r\n\r\n" + row.details;
        if (details.size() > 7500) details = details.substr(0, 7500) + L"\r\n… (показана часть данных)";
        MessageBoxW(window, details.c_str(), L"Подробности проверки", row.risk == AuditRisk::Critical ? MB_ICONWARNING : MB_ICONINFORMATION);
    }

    LRESULT DrawFinding(HWND list, const Findings& rows, NMLVCUSTOMDRAW* draw)
    {
        if (draw->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
        if (draw->nmcd.dwDrawStage != CDDS_ITEMPREPAINT || draw->nmcd.lItemlParam <= 0 ||
            static_cast<size_t>(draw->nmcd.lItemlParam) > rows.size()) return CDRF_DODEFAULT;
        if (ListView_GetItemState(list, static_cast<int>(draw->nmcd.dwItemSpec), LVIS_SELECTED)) return CDRF_DODEFAULT;
        switch (rows[static_cast<size_t>(draw->nmcd.lItemlParam - 1)].risk) {
        case AuditRisk::Critical: draw->clrText = RGB(145, 22, 27); draw->clrTextBk = RGB(255, 222, 222); break;
        case AuditRisk::Review: draw->clrText = RGB(126, 69, 8); draw->clrTextBk = RGB(255, 241, 207); break;
        case AuditRisk::Unknown: draw->clrText = RGB(80, 86, 95); draw->clrTextBk = RGB(235, 237, 240); break;
        case AuditRisk::Okay: draw->clrText = RGB(23, 100, 54); draw->clrTextBk = RGB(223, 245, 229); break;
        default: break;
        }
        return CDRF_DODEFAULT;
    }

    void SwitchTab(App& app)
    {
        const int selected = TabCtrl_GetCurSel(app.tabs);
        ShowWindow(app.list, selected <= 0 ? SW_SHOW : SW_HIDE);
        ShowWindow(app.remoteList, selected == 1 ? SW_SHOW : SW_HIDE);
        ShowWindow(app.networkList, selected == 2 ? SW_SHOW : SW_HIDE);

        ShowWindow(app.antivirusList, selected == 3 ? SW_SHOW : SW_HIDE);
        ShowWindow(app.softwareList, selected == 4 ? SW_SHOW : SW_HIDE);
        for (HWND control : {app.softwareMatches, app.softwareInventory, app.softwareIssues, app.softwareViewNote}) {
            ShowWindow(control, selected == 4 ? SW_SHOW : SW_HIDE);
        }

        ShowWindow(app.startupList, selected == 6 ? SW_SHOW : SW_HIDE);
        for (HWND control : {app.startupMatches, app.startupInventory, app.startupIssues, app.startupSource, app.startupViewNote})
            ShowWindow(control, selected == 6 ? SW_SHOW : SW_HIDE);
        ShowWindow(app.ruleList, selected == 5 ? SW_SHOW : SW_HIDE);
        ShowWindow(app.ruleStatus, selected == 5 ? SW_SHOW : SW_HIDE);
        for (size_t i = 0; i < 5; ++i) {
            for (HWND control : {app.ruleLabels[i], app.ruleFields[i], app.ruleButtons[i]})
                ShowWindow(control, selected == 5 ? SW_SHOW : SW_HIDE);
        }

        if (selected == 6) {
            SetWindowTextW(app.summary, app.startupSummary.c_str());
            SetWindowTextW(app.note, L"Признаки требуют ручной проверки. Двойной клик — путь, подпись, права и причина. Ничего не запускается.");
        }
        else if (selected == 5) {
            SetWindowTextW(app.summary, RuleConfigSummary(app).c_str());
            const auto note = L"Файл: " + app.ruleConfig.path;
            SetWindowTextW(app.note, note.c_str());
        }
        else if (selected == 4) {
            SetWindowTextW(app.summary, app.softwareSummary.c_str());
            SetWindowTextW(app.note, L"Локальный список контроля (вкладка «Правила ПО»); не антивирусное сканирование. Двойной клик — подробности.");
        }
        else if (selected == 3) {
            SetWindowTextW(app.summary, app.antivirusSummary.c_str());
            SetWindowTextW(app.note, L"Сведения Windows и история Defender. Журналы других антивирусов не читаются. Двойной клик — детали.");
        }
        else if (selected == 2) {
            SetWindowTextW(app.summary, app.networkSummary.c_str());
            SetWindowTextW(app.note, L"Подключения видны в сеансе запуска. Двойной клик покажет подробности и ACL общего ресурса.");
        }
        else if (selected == 1) {
            SetWindowTextW(app.summary, app.remoteSummary.c_str());
            SetWindowTextW(app.note, L"Двойной клик по строке покажет источники. Run/RunOnce — записи реестра, включая загруженные профили.");
        }
        else {
            SetWindowTextW(app.summary, app.adminSummary.c_str());
            SetWindowTextW(app.note, app.elevated
                ? L"«Пароль не обязателен» — флаг учётки. Фактический пароль не проверяется."
                : L"Запущено без повышения прав. При ограничениях запустите от имени администратора.");
        }
    }

    void ShowResult(App& app)
    {
        auto result = app.pending.get();
        app.adminSummary = ShowAdmins(app.list, result.admins);
        app.remoteSummary = ShowRemote(app.remoteList, result.remote);
        app.remote = std::move(result.remote);
        app.networkSummary = ShowNetwork(app.networkList, result.network);
        app.network = std::move(result.network);
        app.antivirus = std::move(result.antivirus);
        app.software = std::move(result.software);
        app.antivirusSummary = ShowFindings(app.antivirusList, app.antivirus);
        app.softwareSummary = SummarizeSoftware(app.software);
        app.softwareReady = true;
        app.startup = std::move(result.startup);
        app.startupSummary = SummarizeStartup(app.startup);
        app.startupReady = true;
        RefreshStartupView(app);
        RefreshSoftwareView(app);
        SwitchTab(app);
    }

    void ShowRemoteDetails(HWND window, const App& app, int index)
    {
        if (index < 0) return;
        LVITEMW item{};
        item.iItem = index;
        item.mask = LVIF_PARAM;
        if (!SendMessageW(app.remoteList, LVM_GETITEMW, 0, reinterpret_cast<LPARAM>(&item))) return;
        if (item.lParam == -1) {
            const auto details = JoinText(app.remote.issues, L"\r\n");
            MessageBoxW(window, details.c_str(), L"Диагностика проверки", MB_ICONINFORMATION);
        }
        else if (item.lParam > 0 && static_cast<size_t>(item.lParam) <= RemoteCount) {
            const auto productIndex = static_cast<size_t>(item.lParam - 1);
            const auto details = JoinText(app.remote.products[productIndex].sources, L"\r\n");
            MessageBoxW(window, details.c_str(), RemoteProducts[productIndex].name, MB_ICONINFORMATION);
        }
    }

    LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
    {
        if (message == WM_NCCREATE) {
            const auto* args = reinterpret_cast<const CREATESTRUCTW*>(lParam);
            SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(args->lpCreateParams));
        }
        auto* app = reinterpret_cast<App*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        if (!app) return DefWindowProcW(window, message, wParam, lParam);

        switch (message) {
        case WM_CREATE:
            return CreateControls(window, *app) ? 0 : -1;
        case WM_GETMINMAXINFO: {
            auto* limits = reinterpret_cast<MINMAXINFO*>(lParam);
            limits->ptMinTrackSize.x = 690;
            limits->ptMinTrackSize.y = 500;
            return 0;
        }
        case WM_SIZE:
            if (app->list && app->ruleStatus && app->note) Layout(window, *app);
            return 0;
        case WM_COMMAND:
            if (HIWORD(wParam) == CBN_SELCHANGE && LOWORD(wParam) == StartupSourceCombo) {
                RefreshStartupView(*app); return 0;
            }
            if (HIWORD(wParam) == BN_CLICKED && LOWORD(wParam) >= StartupMatchesButton && LOWORD(wParam) <= StartupIssuesButton) {
                app->startupView = LOWORD(wParam) == StartupMatchesButton ? SoftwareView::Matches :
                    LOWORD(wParam) == StartupInventoryButton ? SoftwareView::Inventory : SoftwareView::Issues;
                RefreshStartupView(*app); return 0;
            }
            if (HIWORD(wParam) == BN_CLICKED && LOWORD(wParam) >= RuleAddButton && LOWORD(wParam) <= RuleResetButton) {
                ChangeRules(window, *app, LOWORD(wParam)); return 0;
            }
            if (HIWORD(wParam) == BN_CLICKED && (LOWORD(wParam) == SoftwareMatchesButton ||
                LOWORD(wParam) == SoftwareInventoryButton || LOWORD(wParam) == SoftwareIssuesButton)) {
                app->softwareView = LOWORD(wParam) == SoftwareMatchesButton ? SoftwareView::Matches :
                    LOWORD(wParam) == SoftwareInventoryButton ? SoftwareView::Inventory : SoftwareView::Issues;
                RefreshSoftwareView(*app);
                return 0;
            }
            if (LOWORD(wParam) == ScanButton && HIWORD(wParam) == BN_CLICKED && !app->pending.valid()) {
                if (!SetTimer(window, ScanTimer, 120, nullptr)) {
                    SetWindowTextW(app->summary, L"Не удалось создать таймер проверки.");
                    return 0;
                }
                EnableWindow(app->button, FALSE);
                ListView_DeleteAllItems(app->list);
                ListView_DeleteAllItems(app->remoteList);
                ListView_DeleteAllItems(app->networkList);
                ListView_DeleteAllItems(app->antivirusList);
                app->software.clear();
                app->softwareReady = false;
                app->softwareView = SoftwareView::Matches;
                app->startup.clear();
                app->startupReady = false;
                app->startupView = SoftwareView::Matches;
                SendMessageW(app->startupSource, CB_SETCURSEL, 0, 0);
                RefreshStartupView(*app);
                RefreshSoftwareView(*app);
                app->adminSummary = app->remoteSummary = app->networkSummary = app->antivirusSummary = app->softwareSummary = app->startupSummary = L"Собираем данные об этом ПК…";
                SwitchTab(*app);
                try {
                    // packaged_task keeps future destruction non-blocking if the window closes.
                    std::packaged_task<AuditResult()> task([config = app->ruleConfig] { return CollectAudit(config); });
                    auto pending = task.get_future();
                    std::thread worker(std::move(task));
                    worker.detach();
                    app->pending = std::move(pending);
                }
                catch (const std::exception&) {
                    KillTimer(window, ScanTimer);
                    EnableWindow(app->button, TRUE);
                    app->adminSummary = app->remoteSummary = app->networkSummary = app->antivirusSummary = app->softwareSummary = app->startupSummary = L"Не удалось запустить проверку.";
                    SwitchTab(*app);
                }
                return 0;
            }
            break;
        case WM_TIMER:
            if (wParam == ScanTimer && app->pending.valid() &&
                app->pending.wait_for(std::chrono::milliseconds(0)) == std::future_status::ready) {
                KillTimer(window, ScanTimer);
                try { ShowResult(*app); }
                catch (const std::exception&) {
                    app->adminSummary = app->remoteSummary = app->networkSummary = app->antivirusSummary = app->softwareSummary = app->startupSummary = L"Не удалось завершить проверку.";
                    SwitchTab(*app);
                }
                EnableWindow(app->button, TRUE);
                return 0;
            }
            break;
        case WM_NOTIFY: {
            const auto* header = reinterpret_cast<const NMHDR*>(lParam);
            if (header->hwndFrom == app->tabs && header->code == TCN_SELCHANGE) {
                SwitchTab(*app);
                return 0;
            }
            if (header->hwndFrom == app->ruleList && header->code == LVN_ITEMCHANGED) {
                const auto* change = reinterpret_cast<const NMLISTVIEW*>(lParam);
                if ((change->uChanged & LVIF_STATE) && (change->uNewState & LVIS_SELECTED) && !(change->uOldState & LVIS_SELECTED))
                    ShowSelectedRule(*app);
                return 0;
            }
            if (header->hwndFrom == app->remoteList && header->code == NM_DBLCLK) {
                ShowRemoteDetails(window, *app, reinterpret_cast<const NMITEMACTIVATE*>(lParam)->iItem);
                return 0;
            }
            if (header->hwndFrom == app->networkList && header->code == NM_DBLCLK) {
                ShowNetworkDetails(window, *app, reinterpret_cast<const NMITEMACTIVATE*>(lParam)->iItem);
                return 0;
            }
            if (header->hwndFrom == app->antivirusList || header->hwndFrom == app->softwareList || header->hwndFrom == app->startupList) {
                const auto& rows = header->hwndFrom == app->antivirusList ? app->antivirus :
                    header->hwndFrom == app->startupList ? app->startup : app->software;
                if (header->code == NM_DBLCLK) {
                    ShowFindingDetails(window, header->hwndFrom, rows, reinterpret_cast<const NMITEMACTIVATE*>(lParam)->iItem);
                    return 0;
                }
                if (header->code == NM_CUSTOMDRAW) return DrawFinding(header->hwndFrom, rows, reinterpret_cast<NMLVCUSTOMDRAW*>(lParam));
            }
            if (header->hwndFrom == app->list && header->code == NM_CUSTOMDRAW) {
                auto* draw = reinterpret_cast<NMLVCUSTOMDRAW*>(lParam);
                if (draw->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
                if (draw->nmcd.dwDrawStage == CDDS_ITEMPREPAINT && draw->nmcd.lItemlParam == 1) {
                    if (!ListView_GetItemState(app->list, static_cast<int>(draw->nmcd.dwItemSpec), LVIS_SELECTED)) {
                        draw->clrText = RGB(143, 38, 17);
                        draw->clrTextBk = RGB(255, 242, 216);
                    }
                }
                return CDRF_DODEFAULT;
            }
            break;
        }
        case WM_DESTROY:
            KillTimer(window, ScanTimer);
            PostQuitMessage(0);
            return 0;
        }
        return DefWindowProcW(window, message, wParam, lParam);
    }
} // namespace

int APIENTRY wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE, _In_ LPWSTR, _In_ int show)
{
    INITCOMMONCONTROLSEX controls{ sizeof(controls), ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES };
    if (!InitCommonControlsEx(&controls)) {
        MessageBoxW(nullptr, L"Не удалось инициализировать таблицу.", L"SecAuditApp", MB_ICONERROR);
        return 1;
    }
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.hInstance = instance;
    wc.lpfnWndProc = WindowProc;
    wc.lpszClassName = WindowClass;
    wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    if (!RegisterClassExW(&wc)) {
        MessageBoxW(nullptr, L"Не удалось зарегистрировать главное окно.", L"SecAuditApp", MB_ICONERROR);
        return 1;
    }

    App app;
    app.ruleConfig = LoadRuleConfig();
    HWND window = CreateWindowExW(0, WindowClass, L"SecAuditApp — аудит рабочего ПК",
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, CW_USEDEFAULT, CW_USEDEFAULT, 1070, 650,
        nullptr, nullptr, instance, &app);
    if (!window) {
        MessageBoxW(nullptr, L"Не удалось создать главное окно.", L"SecAuditApp", MB_ICONERROR);
        return 1;
    }
    ShowWindow(window, show);
    UpdateWindow(window);
    MSG message{};
    BOOL status;
    while ((status = GetMessageW(&message, nullptr, 0, 0)) > 0) {
        if (!IsDialogMessageW(window, &message)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    return status < 0 ? 1 : static_cast<int>(message.wParam);
}
