// 本机权限边界公共工具：文件内容哈希、用户 SID 解析、进程身份查询。
use std::path::{Path, PathBuf};

pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (i, &wi) in w.iter().enumerate() {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, value) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: [u8; 64] = data[..64].try_into().unwrap();
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finish(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

pub fn sha256_file(path: &Path) -> anyhow::Result<[u8; 32]> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finish())
}

pub fn paths_eq_ci(a: &Path, b: &Path) -> bool {
    a.as_os_str()
        .to_string_lossy()
        .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
}



/// 受保护的机器级数据目录：%ProgramData%\FindStutter（Known Folder API 解析，不读环境变量）C28 C37
pub fn program_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        use windows::Win32::System::Com::CoTaskMemFree;
        use windows::Win32::UI::Shell::{FOLDERID_ProgramData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
        unsafe {
            if let Ok(pwstr) = SHGetKnownFolderPath(&FOLDERID_ProgramData, KF_FLAG_DEFAULT, None) {
                let ptr = pwstr.0;
                if !ptr.is_null() {
                    let mut len = 0usize;
                    while *ptr.add(len) != 0 {
                        len += 1;
                    }
                    let base = PathBuf::from(std::ffi::OsString::from_wide(std::slice::from_raw_parts(
                        ptr, len,
                    )));
                    CoTaskMemFree(Some(pwstr.0.cast()));
                    if !base.as_os_str().is_empty() {
                        return base.join("FindStutter");
                    }
                }
            }
        }
        PathBuf::from(r"C:\ProgramData\FindStutter")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(r"C:\ProgramData\FindStutter")
    }
}

pub fn default_db_path() -> PathBuf {
    program_data_dir().join("stutter.db")
}

/// 用 symlink_metadata 判断路径项是否存在，不跟随重解析点，悬空重解析点也视为存在。C1
pub fn path_exists_no_follow(path: &Path) -> anyhow::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// 用户级状态目录：%LOCALAPPDATA%\FindStutter（界面偏好、窗口位置等）
pub fn app_state_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("FindStutter")
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use windows::core::{PCWSTR, PWSTR, w};
    use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        ConvertStringSidToSidW, GetNamedSecurityInfoW, GetSecurityInfo, SE_FILE_OBJECT,
        SE_KERNEL_OBJECT, SDDL_REVISION_1, SetNamedSecurityInfoW,
    };
    use windows::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce,
        GetSecurityDescriptorControl, GetSecurityDescriptorDacl, GetSidSubAuthority,
        GetSidSubAuthorityCount, GetTokenInformation, IsValidSid,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PROTECTED_DACL_SECURITY_INFORMATION,
        PSID, SECURITY_ATTRIBUTES, SE_DACL_PROTECTED, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
        TokenElevation, TokenIntegrityLevel, TokenIsAppContainer, TokenSessionId, TokenUser,
        TOKEN_MANDATORY_LABEL,
    };
    use windows::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetFileInformationByHandle, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        OPEN_EXISTING,
    };
    use windows::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
    use windows::Win32::System::Threading::{
        GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    /// 写/删除/改权限类位（GENERIC_WRITE、GENERIC_ALL、WRITE_DAC、WRITE_OWNER、DELETE 与文件写删低位）
    pub(crate) const WRITE_DELETE_FORBIDDEN_MASK: u32 = 0x4000_0000
        | 0x1000_0000
        | 0x0004_0000
        | 0x0008_0000
        | 0x0001_0000
        | 0x0000_0002
        | 0x0000_0004
        | 0x0000_0010
        | 0x0000_0040
        | 0x0000_0100;

    fn is_privileged_sid(sid: &str) -> bool {
        matches!(sid, "S-1-5-18" | "S-1-5-32-544")
    }

    unsafe fn sid_to_string(sid: PSID) -> Option<String> {
        if sid.0.is_null() {
            return None;
        }
        unsafe {
            let mut out = PWSTR::null();
            ConvertSidToStringSidW(sid, &mut out).ok()?;
            let text = out.to_string().ok();
            let _ = LocalFree(Some(HLOCAL(out.0.cast())));
            text
        }
    }

    fn token_user_sid_string(token: HANDLE) -> Option<String> {
        unsafe {
            let mut needed = 0u32;
            let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
            if needed == 0 {
                return None;
            }
            let mut buf = vec![0u8; needed as usize];
            GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr().cast()),
                needed,
                &mut needed,
            )
            .ok()?;
            let user = &*(buf.as_ptr() as *const TOKEN_USER);
            sid_to_string(user.User.Sid)
        }
    }

    fn current_token() -> Option<HANDLE> {
        unsafe {
            let mut token = HANDLE::default();
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).ok()?;
            Some(token)
        }
    }

    pub fn current_user_sid_string() -> Option<String> {
        let token = current_token()?;
        let sid = token_user_sid_string(token);
        unsafe {
            let _ = CloseHandle(token);
        }
        sid
    }

    fn is_service_account(sid: &str) -> bool {
        matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20")
    }

    /// 交互登录用户 SID：保留给兼容调用方；owner 授权请使用 ipc_owner_sid。
    pub fn interactive_user_sid_string() -> Option<String> {
        let current = current_user_sid_string()?;
        if !is_service_account(&current) {
            return Some(current);
        }
        unsafe {
            let session = WTSGetActiveConsoleSessionId();
            if session == u32::MAX {
                return None;
            }
            let mut token = HANDLE::default();
            WTSQueryUserToken(session, &mut token).ok()?;
            let sid = token_user_sid_string(token);
            let _ = CloseHandle(token);
            sid
        }
    }

    pub fn process_user_sid_string(pid: u32) -> Option<String> {
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let mut token = HANDLE::default();
            let ok = OpenProcessToken(process, TOKEN_QUERY, &mut token).is_ok();
            let _ = CloseHandle(process);
            if !ok {
                return None;
            }
            let sid = token_user_sid_string(token);
            let _ = CloseHandle(token);
            sid
        }
    }

    pub fn process_is_elevated(pid: u32) -> bool {
        unsafe {
            let Ok(process) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
                return false;
            };
            let mut token = HANDLE::default();
            let ok = OpenProcessToken(process, TOKEN_QUERY, &mut token).is_ok();
            let _ = CloseHandle(process);
            if !ok {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION::default();
            let mut size = 0u32;
            let res = GetTokenInformation(
                token,
                TokenElevation,
                Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut size,
            );
            let _ = CloseHandle(token);
            res.is_ok() && elevation.TokenIsElevated != 0
        }
    }

    /// 对传入的已打开进程句柄查询 token 信息：
    /// (TokenUser SID, SessionId, Integrity RID, IsAppContainer, TokenIsElevated)。
    /// 全程只使用传入句柄与其打开的 token 句柄，不按 PID 重新打开进程。C1
    pub fn process_handle_token_info(process: HANDLE) -> Option<(String, u32, u32, bool, bool)> {
        unsafe {
            let mut token = HANDLE::default();
            OpenProcessToken(process, TOKEN_QUERY, &mut token).ok()?;
            let result = (|| -> Option<(String, u32, u32, bool, bool)> {
                let sid = token_user_sid_string(token)?;
                let mut ret_len = 0u32;
                let mut session_id = 0u32;
                GetTokenInformation(
                    token,
                    TokenSessionId,
                    Some((&mut session_id as *mut u32).cast()),
                    std::mem::size_of::<u32>() as u32,
                    &mut ret_len,
                )
                .ok()?;

                let mut needed = 0u32;
                let _ = GetTokenInformation(token, TokenIntegrityLevel, None, 0, &mut needed);
                if needed == 0 {
                    return None;
                }
                let mut buf = vec![0u8; needed as usize];
                GetTokenInformation(
                    token,
                    TokenIntegrityLevel,
                    Some(buf.as_mut_ptr().cast()),
                    needed,
                    &mut needed,
                )
                .ok()?;
                let label = &*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL);
                let label_sid = label.Label.Sid;
                if label_sid.0.is_null() {
                    return None;
                }
                let count = *GetSidSubAuthorityCount(label_sid);
                if count == 0 {
                    return None;
                }
                let integrity_rid = *GetSidSubAuthority(label_sid, u32::from(count) - 1);

                let mut app_container = 0u32;
                GetTokenInformation(
                    token,
                    TokenIsAppContainer,
                    Some((&mut app_container as *mut u32).cast()),
                    std::mem::size_of::<u32>() as u32,
                    &mut ret_len,
                )
                .ok()?;

                let mut elevation = TOKEN_ELEVATION::default();
                GetTokenInformation(
                    token,
                    TokenElevation,
                    Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
                    std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                    &mut ret_len,
                )
                .ok()?;

                Some((
                    sid,
                    session_id,
                    integrity_rid,
                    app_container != 0,
                    elevation.TokenIsElevated != 0,
                ))
            })();
            let _ = CloseHandle(token);
            result
        }
    }

    pub fn process_exe_path(pid: u32) -> Option<PathBuf> {
        use std::os::windows::ffi::OsStringExt;
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let mut buf = vec![0u16; 32768];
            let mut len = buf.len() as u32;
            let res = QueryFullProcessImageNameW(
                process,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            );
            let _ = CloseHandle(process);
            res.ok()?;
            let path = PathBuf::from(std::ffi::OsString::from_wide(&buf[..len as usize]));
            (!path.to_string_lossy().starts_with(r"\\")).then_some(path)
        }
    }

    pub fn process_session_id(pid: u32) -> Option<u32> {
        use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
        unsafe {
            let mut session = 0u32;
            ProcessIdToSessionId(pid, &mut session).ok()?;
            Some(session)
        }
    }

    pub fn process_creation_time_ticks(pid: u32) -> Option<u64> {
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let ticks = handle_creation_time_ticks(process);
            let _ = CloseHandle(process);
            ticks
        }
    }

    pub fn handle_creation_time_ticks(process: HANDLE) -> Option<u64> {
        unsafe {
            let mut creation = windows::Win32::Foundation::FILETIME::default();
            let mut exit = windows::Win32::Foundation::FILETIME::default();
            let mut kernel = windows::Win32::Foundation::FILETIME::default();
            let mut user = windows::Win32::Foundation::FILETIME::default();
            GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user).ok()?;
            Some(((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64)
        }
    }

    pub fn current_session_id() -> Option<u32> {
        process_session_id(std::process::id())
    }

    /// 当前交互登录会话 ID：普通进程返回自身会话；服务进程返回控制台会话。
    pub fn interactive_session_id() -> Option<u32> {
        if current_is_service_account() {
            let session = unsafe { WTSGetActiveConsoleSessionId() };
            (session != u32::MAX).then_some(session)
        } else {
            current_session_id()
        }
    }

    /// 本进程是否以 SYSTEM/服务账户运行。
    pub fn current_is_service_account() -> bool {
        current_user_sid_string()
            .map(|s| is_service_account(&s))
            .unwrap_or(false)
    }

    pub fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// 兼容保留：交互用户管道 SDDL；跨账户隔离的新代码请用 owner_scoped_sddl。
    pub fn user_pipe_sddl(user_rights: &str) -> Option<String> {
        let sid = interactive_user_sid_string()?;
        Some(format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;{user_rights};;;{sid})"))
    }

    /// 兼容保留：交互用户共享内存 SDDL。
    pub fn user_shm_sddl() -> Option<String> {
        let sid = interactive_user_sid_string()?;
        Some(format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;{sid})"))
    }

    pub fn current_user_sddl_wide() -> Vec<u16> {
        let sid = current_user_sid_string().unwrap_or_default();
        wide(&format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})"))
    }

    fn enable_privilege(name: &str) {
        use windows::Win32::Security::{
            AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
            TOKEN_PRIVILEGES,
        };
        let wname = wide(name);
        unsafe {
            let Some(token) = current_token_adjust() else { return };
            let mut luid = windows::Win32::Foundation::LUID::default();
            if LookupPrivilegeValueW(None, PCWSTR(wname.as_ptr()), &mut luid).is_ok() {
                let tp = TOKEN_PRIVILEGES {
                    PrivilegeCount: 1,
                    Privileges: [LUID_AND_ATTRIBUTES {
                        Luid: luid,
                        Attributes: SE_PRIVILEGE_ENABLED,
                    }],
                };
                let _ = AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None);
            }
            let _ = CloseHandle(token);
        }
    }

    fn current_token_adjust() -> Option<HANDLE> {
        use windows::Win32::Security::{TOKEN_ADJUST_PRIVILEGES, TOKEN_QUERY};
        unsafe {
            let mut token = HANDLE::default();
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token,
            )
            .ok()?;
            Some(token)
        }
    }

    /// 当前进程是否为有效 Administrators 成员且处于提权状态（或 SYSTEM）。
    pub fn current_is_elevated_admin() -> bool {
        unsafe {
            let wsid = wide("S-1-5-32-544");
            let mut admins_sid = PSID::default();
            if ConvertStringSidToSidW(PCWSTR(wsid.as_ptr()), &mut admins_sid).is_err() {
                return false;
            }
            let mut member = windows::core::BOOL(0);
            let ok = windows::Win32::Security::CheckTokenMembership(
                None,
                admins_sid,
                &mut member,
            )
            .is_ok()
                && member.as_bool();
            let _ = LocalFree(Some(HLOCAL(admins_sid.0)));
            ok && (process_is_elevated(std::process::id())
                || current_user_sid_string().as_deref() == Some("S-1-5-18"))
        }
    }

    struct OwnedSd(PSECURITY_DESCRIPTOR);

    impl Drop for OwnedSd {
        fn drop(&mut self) {
            unsafe {
                if !self.0.0.is_null() {
                    let _ = LocalFree(Some(HLOCAL(self.0.0)));
                }
            }
        }
    }

    fn build_sd(sddl: &str) -> anyhow::Result<OwnedSd> {
        let w = wide(sddl);
        unsafe {
            let mut sd = PSECURITY_DESCRIPTOR::default();
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(w.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )?;
            Ok(OwnedSd(sd))
        }
    }

    fn sd_security_attributes(sd: &OwnedSd) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0.0,
            bInheritHandle: false.into(),
        }
    }

    pub fn set_dacl_sddl(path: &Path, sddl: &str) -> anyhow::Result<()> {
        let wpath = wide(&path.to_string_lossy());
        unsafe {
            let sd = build_sd(sddl)?;
            let mut present = windows::core::BOOL(0);
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut defaulted = windows::core::BOOL(0);
            // C1: 同步把 NTFS 所有者固定为 BA，确保 verify_trusted_* 校验所有者时确定通过（即使创建者凭据为个人管理员 SID）。
            let ba_sd = build_sd("O:BA")?;
            let mut ba_owner: PSID = PSID::default();
            windows::Win32::Security::GetSecurityDescriptorOwner(
                ba_sd.0,
                &mut ba_owner,
                &mut defaulted,
            )?;
            let parsed = GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted);
            let result = if parsed.is_ok() && present.as_bool() && !dacl.is_null() {
                SetNamedSecurityInfoW(
                    PCWSTR(wpath.as_ptr()),
                    SE_FILE_OBJECT,
                    windows::Win32::Security::OWNER_SECURITY_INFORMATION
                        | DACL_SECURITY_INFORMATION
                        | PROTECTED_DACL_SECURITY_INFORMATION,
                    Some(ba_owner),
                    None,
                    Some(dacl),
                    None,
                )
            } else {
                windows::Win32::Foundation::WIN32_ERROR(1338)
            };
            anyhow::ensure!(result.0 == 0, "设置 ACL 失败: {}", result.0);
        }
        Ok(())
    }

    /// 读取文件/目录当前 DACL 的 SDDL 文本，用于验收测试普通用户是否被限制为只读
    pub fn dacl_sddl_string(path: &Path) -> anyhow::Result<String> {
        use windows::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1,
        };
        let wpath = wide(&path.to_string_lossy());
        unsafe {
            let mut sd = PSECURITY_DESCRIPTOR::default();
            let err = GetNamedSecurityInfoW(
                PCWSTR(wpath.as_ptr()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
                &mut sd,
            );
            anyhow::ensure!(err.0 == 0, "读取 DACL 失败: {}", err.0);
            let mut out = PWSTR::null();
            let res = ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut out,
                None,
            );
            let text = if res.is_ok() { out.to_string().ok() } else { None };
            if !out.0.is_null() {
                let _ = LocalFree(Some(HLOCAL(out.0.cast())));
            }
            let _ = LocalFree(Some(HLOCAL(sd.0)));
            text.ok_or_else(|| anyhow::anyhow!("转换 DACL 失败"))
        }
    }

    pub fn owner_sid_string(path: &Path) -> anyhow::Result<String> {
        let wpath = wide(&path.to_string_lossy());
        unsafe {
            let mut owner = PSID::default();
            let mut sd = PSECURITY_DESCRIPTOR::default();
            let err = GetNamedSecurityInfoW(
                PCWSTR(wpath.as_ptr()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                Some(&mut owner),
                None,
                None,
                None,
                &mut sd,
            );
            anyhow::ensure!(err.0 == 0, "读取所有者失败: {}", err.0);
            let text = sid_to_string(owner);
            let _ = LocalFree(Some(HLOCAL(sd.0)));
            text.ok_or_else(|| anyhow::anyhow!("转换所有者 SID 失败"))
        }
    }

    fn check_dacl_rules(
        dacl: *const ACL,
        mut allow_ace: impl FnMut(u32, &str) -> bool,
    ) -> anyhow::Result<bool> {
        if dacl.is_null() {
            return Ok(false);
        }
        unsafe {
            let count = (*dacl).AceCount as u32;
            for idx in 0..count {
                let mut ace_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
                GetAce(dacl, idx, &mut ace_ptr)?;
                if ace_ptr.is_null() {
                    anyhow::bail!("GetAce 返回空指针");
                }
                let header = &*(ace_ptr as *const ACE_HEADER);
                if header.AceType == 1 {
                    continue;
                }
                if header.AceType != 0 {
                    return Ok(false);
                }
                let ace = &*(ace_ptr as *const ACCESS_ALLOWED_ACE);
                let sid_ptr = PSID(std::ptr::addr_of!(ace.SidStart) as *mut std::ffi::c_void);
                let Some(sid) = sid_to_string(sid_ptr) else {
                    return Ok(false);
                };
                if !allow_ace(ace.Mask, &sid) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn named_path_dacl(path: &Path) -> anyhow::Result<(OwnedSd, bool, *mut ACL)> {
        let wpath = wide(&path.to_string_lossy());
        unsafe {
            let mut sd = PSECURITY_DESCRIPTOR::default();
            let err = GetNamedSecurityInfoW(
                PCWSTR(wpath.as_ptr()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
                &mut sd,
            );
            anyhow::ensure!(err.0 == 0, "读取 DACL 失败: {}", err.0);
            let owned = OwnedSd(sd);
            let mut present = windows::core::BOOL(0);
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut defaulted = windows::core::BOOL(0);
            GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted)?;
            Ok((owned, present.as_bool(), dacl))
        }
    }

    fn verify_dir_dacl(path: &Path) -> anyhow::Result<()> {
        let (sd, present, dacl) = named_path_dacl(path)?;
        anyhow::ensure!(present && !dacl.is_null(), "目录 DACL 为空: {}", path.display());
        unsafe {
            let mut control = 0u16;
            let mut revision = 0u32;
            GetSecurityDescriptorControl(sd.0, &mut control, &mut revision)?;
            anyhow::ensure!(
                control & SE_DACL_PROTECTED.0 != 0,
                "目录 DACL 未受保护（继承未关闭）: {}",
                path.display()
            );
        }
        let ok = check_dacl_rules(dacl, |mask, sid| {
            is_privileged_sid(sid) || (mask & WRITE_DELETE_FORBIDDEN_MASK) == 0
        })?;
        anyhow::ensure!(
            ok,
            "目录 DACL 允许非 SYSTEM/Administrators 写入或删除: {}",
            path.display()
        );
        Ok(())
    }

    fn verify_owner_sid_file_dacl(path: &Path) -> anyhow::Result<()> {
        let (sd, present, dacl) = named_path_dacl(path)?;
        anyhow::ensure!(present && !dacl.is_null(), "owner 文件 DACL 为空");
        unsafe {
            let mut control = 0u16;
            let mut revision = 0u32;
            GetSecurityDescriptorControl(sd.0, &mut control, &mut revision)?;
            anyhow::ensure!(control & SE_DACL_PROTECTED.0 != 0, "owner 文件 DACL 未受保护");
        }
        let ok = check_dacl_rules(dacl, |_, sid| is_privileged_sid(sid))?;
        anyhow::ensure!(ok, "owner 文件 DACL 包含非 SYSTEM/Administrators 授权");
        Ok(())
    }

    pub(crate) fn sddl_dir_dacl_has_untrusted_write(sddl: &str) -> anyhow::Result<bool> {
        let sd = build_sd(sddl)?;
        unsafe {
            let mut present = windows::core::BOOL(0);
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut defaulted = windows::core::BOOL(0);
            GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted)?;
            if !present.as_bool() || dacl.is_null() {
                return Ok(true);
            }
            Ok(!check_dacl_rules(dacl, |mask, sid| {
                is_privileged_sid(sid) || (mask & WRITE_DELETE_FORBIDDEN_MASK) == 0
            })?)
        }
    }

    /// 校验已打开内核对象（管道/事件/共享内存）的 DACL 与对象所有者：仅允许 SY、BA 与持久化 owner。
    pub(crate) fn verify_kernel_object_security(
        handle: HANDLE,
        owner_sid: &str,
        owner_forbidden_mask: u32,
    ) -> bool {
        unsafe {
            let mut obj_owner = PSID::default();
            let mut sd = PSECURITY_DESCRIPTOR::default();
            let err = GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                Some(&mut obj_owner),
                None,
                None,
                None,
                Some(&mut sd),
            );
            if err.0 != 0 || sd.0.is_null() {
                return false;
            }
            let owned = OwnedSd(sd);
            let owner_text = sid_to_string(obj_owner).unwrap_or_default();
            if !(is_privileged_sid(&owner_text) || owner_text == owner_sid) {
                return false;
            }
            let mut present = windows::core::BOOL(0);
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut defaulted = windows::core::BOOL(0);
            if GetSecurityDescriptorDacl(owned.0, &mut present, &mut dacl, &mut defaulted).is_err()
                || !present.as_bool()
                || dacl.is_null()
            {
                return false;
            }
            check_dacl_rules(dacl, |mask, sid| {
                is_privileged_sid(sid)
                    || (sid == owner_sid && (mask & owner_forbidden_mask) == 0)
            })
            .unwrap_or(false)
        }
    }

    pub(crate) fn ensure_single_hardlink(path: &Path) -> anyhow::Result<()> {
        let wpath = wide(&path.to_string_lossy());
        unsafe {
            let h = CreateFileW(
                PCWSTR(wpath.as_ptr()),
                0x80, // FILE_READ_ATTRIBUTES
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )?;
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            let res = GetFileInformationByHandle(h, &mut info);
            let _ = CloseHandle(h);
            res?;
            anyhow::ensure!(
                info.nNumberOfLinks <= 1,
                "文件存在多个硬链接，拒绝打开: {}",
                path.display()
            );
            anyhow::ensure!(
                info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0,
                "文件是重解析点，拒绝打开: {}",
                path.display()
            );
            anyhow::ensure!(
                info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0,
                "目标是目录，不是普通文件: {}",
                path.display()
            );
        }
        Ok(())
    }

    fn file_is_reparse(path: &Path) -> anyhow::Result<bool> {
        use std::os::windows::fs::MetadataExt;
        match std::fs::symlink_metadata(path) {
            Ok(m) => Ok(m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    pub fn validate_service_db_location(db_path: &Path) -> anyhow::Result<PathBuf> {
        use std::path::Component;
        anyhow::ensure!(db_path.is_absolute(), "数据库路径必须是绝对路径");
        for comp in db_path.components() {
            anyhow::ensure!(
                !matches!(comp, Component::ParentDir | Component::CurDir),
                "数据库路径不得包含相对跳转片段: {}",
                db_path.display()
            );
        }
        let base = program_data_dir();
        let base_comps: Vec<String> = base
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
            .collect();
        let path_comps: Vec<String> = db_path
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
            .collect();
        anyhow::ensure!(
            path_comps.len() > base_comps.len() && path_comps[..base_comps.len()] == base_comps[..],
            "服务数据库必须位于受保护目录 {} 内，拒绝越界路径 {}",
            base.display(),
            db_path.display()
        );
        Ok(db_path.to_path_buf())
    }

    /// 构造从 program_data_dir()（含）到 dir（含）的目录链；绝不包含 ProgramData 根目录。
    pub(crate) fn build_trusted_dir_chain(dir: &Path, base: &Path) -> anyhow::Result<Vec<PathBuf>> {
        use std::path::Component;
        for comp in dir.components() {
            anyhow::ensure!(
                !matches!(comp, Component::ParentDir | Component::CurDir),
                "目录路径不得含相对跳转片段: {}",
                dir.display()
            );
        }
        let base_comps: Vec<String> = base
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
            .collect();
        let dir_comps: Vec<String> = dir
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
            .collect();
        anyhow::ensure!(
            dir_comps.len() >= base_comps.len()
                && dir_comps[..base_comps.len()] == base_comps[..],
            "目录不在受保护专用目录 {} 内: {}",
            base.display(),
            dir.display()
        );
        let mut rev = Vec::new();
        let mut cur = dir.to_path_buf();
        loop {
            rev.push(cur.clone());
            if paths_eq_ci(&cur, base) {
                break;
            }
            cur = cur
                .parent()
                .ok_or_else(|| anyhow::anyhow!("目录链无法回溯到 {}: {}", base.display(), dir.display()))?
                .to_path_buf();
        }
        rev.reverse();
        Ok(rev)
    }

    fn verify_trusted_dir_entry(p: &Path) -> anyhow::Result<()> {
        use std::os::windows::fs::MetadataExt;
        let m = std::fs::symlink_metadata(p)?;
        anyhow::ensure!(
            m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0,
            "拒绝重解析目录 {}",
            p.display()
        );
        anyhow::ensure!(m.is_dir(), "路径不是目录: {}", p.display());
        let owner = owner_sid_string(p)?;
        anyhow::ensure!(
            is_privileged_sid(&owner),
            "目录所有者不是 SYSTEM/管理员（{}: {owner}），拒绝使用",
            p.display()
        );
        verify_dir_dacl(p)
    }

    pub(crate) fn verify_trusted_dir_chain(dir: &Path) -> anyhow::Result<()> {
        let base = program_data_dir();
        let chain = build_trusted_dir_chain(dir, &base)?;
        for p in &chain {
            match std::fs::symlink_metadata(p) {
                Ok(_) => verify_trusted_dir_entry(p)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    fn dir_sddl_for(owner_sid: Option<&str>) -> String {
        let mut sddl = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)".to_string();
        if let Some(sid) = owner_sid {
            sddl.push_str(&format!("(A;OICI;GRGX;;;{sid})"));
        }
        sddl
    }

    fn file_sddl_for(owner_sid: Option<&str>) -> String {
        let mut sddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)".to_string();
        if let Some(sid) = owner_sid {
            sddl.push_str(&format!("(A;;GR;;;{sid})"));
        }
        sddl
    }

    const OWNER_FILE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

    // C1: 仅做加固前的结构/重解析点检查，不要求目录已经处于加固后的 DACL 状态。
    fn verify_chain_no_reparse_pre_harden(dir: &Path) -> anyhow::Result<()> {
        use std::os::windows::fs::MetadataExt;
        let base = program_data_dir();
        let chain = build_trusted_dir_chain(dir, &base)?;
        for cur in &chain {
            match std::fs::symlink_metadata(cur) {
                Ok(m) => {
                    anyhow::ensure!(m.is_dir(), "路径不是目录: {}", cur.display());
                    anyhow::ensure!(
                        m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0,
                        "拒绝重解析目录 {}",
                        cur.display()
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    // C1: 改写权限前核对文件类型、所有者和写权限。
    fn verify_existing_file_before_takeover(path: &Path) -> anyhow::Result<()> {
        verify_file_shape_pre_harden(path)?;
        let dacl = dacl_sddl_string(path)?;
        anyhow::ensure!(!sddl_dir_dacl_has_untrusted_write(&dacl)?, "文件允许非特权主体写入，拒绝接管: {}", path.display());
        let owner = owner_sid_string(path)?;
        let me = current_user_sid_string();
        anyhow::ensure!(
            is_privileged_sid(&owner) || me.as_deref() == Some(owner.as_str()),
            "既有文件所有者不可信（{}: {owner}），拒绝改 ACL 接管",
            path.display()
        );
        Ok(())
    }

    pub(crate) fn ensure_trusted_dir_created(dir: &Path, owner_sid: Option<&str>) -> anyhow::Result<()> {
        use std::os::windows::fs::MetadataExt;
        verify_chain_no_reparse_pre_harden(dir)?;
        let base = program_data_dir();
        let chain = build_trusted_dir_chain(dir, &base)?;
        let sddl = dir_sddl_for(owner_sid);
        for cur in &chain {
            match std::fs::symlink_metadata(cur) {
                Ok(m) => {
                    anyhow::ensure!(m.is_dir(), "路径不是目录: {}", cur.display());
                    anyhow::ensure!(
                        m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0,
                        "拒绝重解析目录 {}",
                        cur.display()
                    );
                    // C1: 已存在目录先验 owner/DACL 可信再改 ACL，绝不先洗白后校验。
                    verify_trusted_dir_entry(cur)?;
                    set_dacl_sddl(cur, &sddl)?;
                    verify_trusted_dir_entry(cur)?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let sd = build_sd(&sddl)?;
                    let sa = sd_security_attributes(&sd);
                    let wcur = wide(&cur.to_string_lossy());
                    let mut created_new = false;
                    unsafe {
                        if CreateDirectoryW(PCWSTR(wcur.as_ptr()), Some(&sa)).is_ok() {
                            created_new = true;
                        } else if !path_exists_no_follow(cur)? {
                            anyhow::bail!("创建受保护目录失败: {}", cur.display());
                        }
                    }
                    // 并发间隙被别的进程抢先创建时按已存在目录校验；新建目录已带保护 SD 只需幂等确认。
                    if !created_new {
                        verify_trusted_dir_entry(cur)?;
                    }
                    set_dacl_sddl(cur, &sddl)?;
                    verify_trusted_dir_entry(cur)?;
                }
                Err(e) => return Err(e.into()),
            }
        }
        verify_trusted_dir_chain(dir)
    }

    #[cfg(test)]
    fn dacl_sids_from_acl(dacl: *mut ACL) -> anyhow::Result<Vec<String>> {
        anyhow::ensure!(!dacl.is_null(), "DACL 为空");
        let mut out = Vec::new();
        unsafe {
            let count = (*dacl).AceCount as u32;
            for idx in 0..count {
                let mut ace_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
                GetAce(dacl, idx, &mut ace_ptr)?;
                if ace_ptr.is_null() {
                    continue;
                }
                let header = &*(ace_ptr as *const ACE_HEADER);
                if header.AceType != 0 {
                    continue;
                }
                let ace = &*(ace_ptr as *const ACCESS_ALLOWED_ACE);
                let sid_ptr = PSID(std::ptr::addr_of!(ace.SidStart) as *mut std::ffi::c_void);
                if let Some(sid) = sid_to_string(sid_ptr) {
                    out.push(sid);
                }
            }
        }
        Ok(out)
    }

    // C1: 返回 DACL 中真实 SID 字符串（ConvertSidToStringSidW），不受 SDDL 把 SID 缩写为 LA/BU/SY 等别名影响。
    #[cfg(test)]
    pub(crate) fn dacl_ace_sids(path: &Path) -> anyhow::Result<Vec<String>> {
        let (_sd, present, dacl) = named_path_dacl(path)?;
        anyhow::ensure!(present, "路径无 DACL: {}", path.display());
        dacl_sids_from_acl(dacl)
    }

    #[cfg(test)]
    pub(crate) fn sddl_ace_sids(sddl: &str) -> anyhow::Result<Vec<String>> {
        let sd = build_sd(sddl)?;
        let mut present = windows::core::BOOL(0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut defaulted = windows::core::BOOL(0);
        unsafe {
            GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted)?;
        }
        anyhow::ensure!(present.as_bool(), "SDDL 无 DACL");
        dacl_sids_from_acl(dacl)
    }

    fn verify_trusted_file_for_acl(path: &Path) -> anyhow::Result<()> {
        let meta = std::fs::symlink_metadata(path)?;
        anyhow::ensure!(meta.is_file(), "路径不是普通文件: {}", path.display());
        anyhow::ensure!(!file_is_reparse(path)?, "文件是重解析点，拒绝处理: {}", path.display());
        ensure_single_hardlink(path)?;
        let owner = owner_sid_string(path)?;
        anyhow::ensure!(
            is_privileged_sid(&owner),
            "文件所有者不是 SYSTEM/管理员（{}: {owner}），拒绝处理",
            path.display()
        );
        Ok(())
    }

    fn verify_file_shape_pre_harden(path: &Path) -> anyhow::Result<()> {
        let meta = std::fs::symlink_metadata(path)?;
        anyhow::ensure!(meta.is_file(), "路径不是普通文件: {}", path.display());
        anyhow::ensure!(!file_is_reparse(path)?, "文件是重解析点，拒绝处理: {}", path.display());
        ensure_single_hardlink(path)?;
        Ok(())
    }

    pub fn verify_existing_target_files_for_acl(db_path: &Path, dir: &Path) -> anyhow::Result<()> {
        for file in std::iter::once(db_path.to_path_buf())
            .chain(db_sidecars(db_path))
            .chain(std::iter::once(dir.join("service_prefs.json")))
        {
            if path_exists_no_follow(&file)? {
                verify_existing_file_before_takeover(&file)?;
            }
        }
        Ok(())
    }

    fn db_sidecars(db_path: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for suffix in ["-journal", "-wal", "-shm"] {
            let mut s = db_path.as_os_str().to_os_string();
            s.push(suffix);
            out.push(PathBuf::from(s));
        }
        out
    }

    pub fn service_owner_file_path(db_path: &Path) -> PathBuf {
        db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join("service_owner.sid")
    }

    pub fn validate_sid_text(sid: &str) -> anyhow::Result<()> {
        let t = sid.trim();
        anyhow::ensure!(
            t.starts_with("S-1-")
                && t.len() <= 184
                && t.bytes().skip(1).all(|b| b.is_ascii_digit() || b == b'-'),
            "无效的用户 SID"
        );
        unsafe {
            let w = wide(t);
            let mut psid = PSID::default();
            ConvertStringSidToSidW(PCWSTR(w.as_ptr()), &mut psid)?;
            let valid = IsValidSid(psid).as_bool();
            let canonical = if valid { sid_to_string(psid) } else { None };
            let _ = LocalFree(Some(HLOCAL(psid.0)));
            anyhow::ensure!(valid && canonical.as_deref() == Some(t), "非规范 SID 文本: {t}");
        }
        Ok(())
    }

    fn validate_owner_sid_text(sid: &str) -> anyhow::Result<()> {
        let t = sid.trim();
        validate_sid_text(t)?;
        anyhow::ensure!(
            !is_service_account(t) && !t.starts_with("S-1-5-80-"),
            "SYSTEM/服务账户不能作为普通数据所有者"
        );
        Ok(())
    }

    fn replace_file_atomic(src: &Path, dst: &Path) -> anyhow::Result<()> {
        use windows::core::HSTRING;
        unsafe {
            MoveFileExW(
                &HSTRING::from(src),
                &HSTRING::from(dst),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )?;
        }
        Ok(())
    }

    /// 用明确 SECURITY_DESCRIPTOR 以 CREATE_NEW 独占创建受保护文件，缩小先创建后改 ACL 窗口。
    fn create_protected_new_file(path: &Path, sddl: &str) -> anyhow::Result<std::fs::File> {
        use std::os::windows::io::FromRawHandle;
        let sd = build_sd(sddl)?;
        let sa = sd_security_attributes(&sd);
        let wpath = wide(&path.to_string_lossy());
        unsafe {
            let h = CreateFileW(
                PCWSTR(wpath.as_ptr()),
                0x4000_0000 | 0x0010_0000, // GENERIC_WRITE | SYNCHRONIZE
                FILE_SHARE_READ,
                Some(&sa),
                CREATE_NEW,
                FILE_FLAGS_AND_ATTRIBUTES(FILE_ATTRIBUTE_NORMAL.0),
                None,
            )?;
            Ok(std::fs::File::from_raw_handle(h.0))
        }
    }

    fn next_temp_suffix() -> String {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        format!("{}.{nanos}.{seq}", std::process::id())
    }

    /// 读取已记录的数据所有者 SID；文件必须受保护、单硬链接、非重解析点且 DACL 仅含 SY/BA。
    pub fn read_service_owner_sid(db_path: &Path) -> anyhow::Result<Option<String>> {
        let path = service_owner_file_path(db_path);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        verify_trusted_file_for_acl(&path)?;
        verify_owner_sid_file_dacl(&path)?;
        let raw = std::fs::read_to_string(&path)?;
        let sid = raw.trim().to_string();
        validate_sid_text(&sid)?;
        Ok(Some(sid))
    }

    fn write_service_owner_sid(db_path: &Path, sid: &str) -> anyhow::Result<()> {
        use std::io::Write;
        validate_owner_sid_text(sid)?;
        let dir = db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| anyhow::anyhow!("数据库路径缺少目录"))?;
        let path = service_owner_file_path(db_path);
        if path_exists_no_follow(&path)? {
            verify_trusted_file_for_acl(&path)?;
        }
        let tmp = dir.join(format!("service_owner-{}.tmp", next_temp_suffix()));
        let result = (|| -> anyhow::Result<()> {
            let mut file = create_protected_new_file(&tmp, OWNER_FILE_SDDL)?;
            file.write_all(sid.as_bytes())?;
            file.sync_all()?;
            drop(file);
            verify_trusted_file_for_acl(&tmp)?;
            replace_file_atomic(&tmp, &path)?;
            set_dacl_sddl(&path, OWNER_FILE_SDDL)?;
            verify_trusted_file_for_acl(&path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }

    fn apply_secure_acls(db_path: &Path, owner_sid: Option<&str>) -> anyhow::Result<()> {
        let dir = db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| anyhow::anyhow!("数据库路径缺少目录"))?;
        let dir_sddl = dir_sddl_for(owner_sid);
        let base = program_data_dir();
        if path_exists_no_follow(&base)? {
            verify_chain_no_reparse_pre_harden(&base)?;
            verify_trusted_dir_entry(&base)?;
            set_dacl_sddl(&base, &dir_sddl)?;
            verify_trusted_dir_entry(&base)?;
        }
        if !paths_eq_ci(dir, &base) {
            verify_chain_no_reparse_pre_harden(dir)?;
            verify_trusted_dir_entry(dir)?;
            set_dacl_sddl(dir, &dir_sddl)?;
            verify_trusted_dir_entry(dir)?;
        }
        let file_sddl = file_sddl_for(owner_sid);
        for file in std::iter::once(db_path.to_path_buf())
            .chain(db_sidecars(db_path))
            .chain(std::iter::once(dir.join("service_prefs.json")))
        {
            if path_exists_no_follow(&file)? {
                verify_existing_file_before_takeover(&file)?;
                set_dacl_sddl(&file, &file_sddl)?;
                verify_trusted_file_for_acl(&file)?;
            }
        }
        Ok(())
    }

    fn ensure_or_set_owner_initial_only(db_path: &Path, sid: &str) -> anyhow::Result<()> {
        use std::path::Component;
        validate_owner_sid_text(sid)?;
        let db = validate_service_db_location(db_path)?;
        let dir = db
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| anyhow::anyhow!("数据库路径缺少目录"))?;
        for comp in dir.components() {
            anyhow::ensure!(!matches!(comp, Component::ParentDir), "数据库目录含非法路径");
        }
        verify_chain_no_reparse_pre_harden(dir)?;
        verify_existing_target_files_for_acl(&db, dir)?;
        match read_service_owner_sid(&db)? {
            Some(existing) => {
                // 已存在 owner 时绝不覆盖、绝不转移归属；按已记录 owner 重刷 ACL。
                ensure_trusted_dir_created(dir, Some(&existing))?;
                apply_secure_acls(&db, Some(&existing))?
            }
            None => {
                anyhow::ensure!(
                    current_is_elevated_admin(),
                    "首次写入数据所有者必须由已提权 Administrators 或 SYSTEM 调用"
                );
                enable_privilege("SeTakeOwnershipPrivilege");
                enable_privilege("SeRestorePrivilege");
                ensure_trusted_dir_created(dir, Some(sid))?;
                write_service_owner_sid(&db, sid)?;
                apply_secure_acls(&db, Some(sid))?
            }
        }
        Ok(())
    }

    /// 仅当 service_owner.sid 不存在时写入初始 owner；已存在时按已记录 owner 重刷 ACL 并返回 Ok。
    pub fn ensure_service_owner(db_path: &Path, sid: &str) -> anyhow::Result<()> {
        ensure_or_set_owner_initial_only(db_path, sid)
    }

    /// 与 ensure_service_owner 语义一致：仅首次初始化写入，绝不覆盖已有 owner 或转移归属。
    pub fn set_service_owner_sid(db_path: &Path, sid: &str) -> anyhow::Result<()> {
        ensure_or_set_owner_initial_only(db_path, sid)
    }

    /// 显式管理员归属转移入口：要求已提权 Administrators 成员身份，原子更新 owner 文件并刷新 ACL。
    pub fn transfer_service_owner(db_path: &Path, new_sid: &str) -> anyhow::Result<()> {
        validate_owner_sid_text(new_sid)?;
        anyhow::ensure!(
            current_is_elevated_admin(),
            "转移数据所有者需要已提权的 Administrators 成员身份"
        );
        if let Some(st) = crate::service_check::query_service_status("FindStutter")? {
            anyhow::ensure!(st.stopped, "转移数据所有者前必须先停止 FindStutter 服务（停服转移，避免旧 IPC 生命周期残留）");
        }
        let db = validate_service_db_location(db_path)?;
        let dir = db
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| anyhow::anyhow!("数据库路径缺少目录"))?;
        verify_trusted_dir_chain(dir)?;
        verify_existing_target_files_for_acl(&db, dir)?;
        enable_privilege("SeTakeOwnershipPrivilege");
        enable_privilege("SeRestorePrivilege");
        ensure_trusted_dir_created(dir, Some(new_sid))?;
        write_service_owner_sid(&db, new_sid)?;
        apply_secure_acls(&db, Some(new_sid))?;
        Ok(())
    }

    /// 在受保护的数据库目录内原子写入服务附属文件：临时文件创建即带受保护 DACL、独占随机名。
    pub fn write_service_data_file(db_path: &Path, name: &str, bytes: &[u8]) -> anyhow::Result<()> {
        use std::io::Write;
        anyhow::ensure!(
            !name.is_empty()
                && !name.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|'])
                && name != "."
                && name != ".."
                && !name.eq_ignore_ascii_case("service_owner.sid"),
            "非法服务文件名"
        );
        let db = validate_service_db_location(db_path)?;
        let dir = db
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| anyhow::anyhow!("数据库路径缺少目录"))?;
        let owner_sid = read_service_owner_sid(&db)?;
        ensure_trusted_dir_created(dir, owner_sid.as_deref())?;
        let target = dir.join(name);
        if path_exists_no_follow(&target)? {
            verify_trusted_file_for_acl(&target)?;
        }
        let tmp = dir.join(format!(".{name}.{}.tmp", next_temp_suffix()));
        let sddl = file_sddl_for(owner_sid.as_deref());
        let result = (|| -> anyhow::Result<()> {
            let mut file = create_protected_new_file(&tmp, &sddl)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            verify_trusted_file_for_acl(&tmp)?;
            replace_file_atomic(&tmp, &target)?;
            set_dacl_sddl(&target, &sddl)?;
            verify_trusted_file_for_acl(&target)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }

    pub fn secure_service_db_path(db_path: &Path) -> anyhow::Result<()> {
        let db = validate_service_db_location(db_path)?;
        let dir = db
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| anyhow::anyhow!("数据库路径缺少目录"))?;
        enable_privilege("SeTakeOwnershipPrivilege");
        enable_privilege("SeRestorePrivilege");
        // 只采用持久化 owner，绝不回退到 interactive_user_sid_string()，避免服务把归属授给当前控制台路人。
        let owner_sid = read_service_owner_sid(&db)?;
        ensure_trusted_dir_created(dir, owner_sid.as_deref())?;
        verify_existing_target_files_for_acl(&db, dir)?;
        if let Some(sid) = owner_sid.as_deref() {
            validate_sid_text(sid)?;
        }
        apply_secure_acls(&db, owner_sid.as_deref())
    }

    /// 非提权 owner 进程无法读取仅 SY/BA 可读的 service_owner.sid 时，从受保护 DB 的受保护 DACL
    /// 提取唯一非特权只读授权 SID（该 ACL 由 service_owner.sid 派生，非 owner 无 READ_CONTROL 读不到）。
    fn owner_sid_from_db_dacl(db_path: &Path) -> Option<String> {
        verify_trusted_file_for_acl(db_path).ok()?;
        let (sd, present, dacl) = named_path_dacl(db_path).ok()?;
        if !present || dacl.is_null() {
            return None;
        }
        unsafe {
            let mut control = 0u16;
            let mut revision = 0u32;
            GetSecurityDescriptorControl(sd.0, &mut control, &mut revision).ok()?;
            if control & SE_DACL_PROTECTED.0 == 0 {
                return None;
            }
        }
        let mut non_priv: Vec<String> = Vec::new();
        let ok = check_dacl_rules(dacl, |mask, sid| {
            if is_privileged_sid(sid) {
                true
            } else {
                if !non_priv.iter().any(|s| s == sid) {
                    non_priv.push(sid.to_string());
                }
                (mask & WRITE_DELETE_FORBIDDEN_MASK) == 0
            }
        })
        .ok()?;
        if !ok || non_priv.len() != 1 {
            return None;
        }
        let sid = non_priv.pop()?;
        validate_owner_sid_text(&sid).ok()?;
        Some(sid)
    }

    /// 读取受保护的 service_owner.sid（严格 SID 文本、owner/ACL 可信校验）；无合法 owner 返回 None，绝不回退交互用户。
    pub fn ipc_owner_sid(db_path: &Path) -> Option<String> {
        if let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            verify_trusted_dir_chain(parent).ok()?;
        }
        if let Ok(Some(sid)) = read_service_owner_sid(db_path) {
            return validate_owner_sid_text(&sid).ok().map(|_| sid);
        }
        owner_sid_from_db_dacl(db_path)
    }

    fn scoped_sddl_for_sid(sid: &str, rights: &str) -> String {
        format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;{rights};;;{sid})")
    }

    pub fn owner_scoped_sddl(db_path: &Path, rights: &str) -> Option<String> {
        if rights.is_empty() || !rights.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return None;
        }
        let sid = read_service_owner_sid(db_path).ok()??;
        Some(scoped_sddl_for_sid(&sid, rights))
    }

    pub fn owner_shm_sddl(db_path: &Path) -> Option<String> {
        owner_scoped_sddl(db_path, "GR")
    }

    // 编译期确认 w! 宏可用
    #[allow(dead_code)]
    fn _w_marker() -> PCWSTR {
        w!("SY")
    }
}

#[cfg(windows)]
pub use win::*;

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    // 触碰共享 ProgramData\FindStutter 根目录的管理员 ACL 测试串行执行，避免互相覆盖根 DACL。
    static ACL_ADMIN_TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn acl_admin_test_lock() -> std::sync::MutexGuard<'static, ()> {
        ACL_ADMIN_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn validate_service_db_location_enforces_programdata_boundary() {
        let base = program_data_dir();
        assert!(validate_service_db_location(&default_db_path()).is_ok());
        assert!(validate_service_db_location(&base.join("stutter.db")).is_ok());
        assert!(validate_service_db_location(Path::new("stutter.db")).is_err());
        assert!(validate_service_db_location(&base).is_err());
        assert!(validate_service_db_location(&base.join("..").join("stutter.db")).is_err());
        assert!(validate_service_db_location(&base.join("..").join("..").join("Windows").join("stutter.db")).is_err());
        assert!(validate_service_db_location(&base.parent().unwrap().join("FindStutterX").join("stutter.db")).is_err());
        assert!(validate_service_db_location(&std::env::temp_dir().join("stutter.db")).is_err());
    }

    #[test]
    fn program_data_dir_uses_known_folder_and_default_db_path() {
        let dir = program_data_dir();
        assert_eq!(dir.file_name().unwrap().to_string_lossy(), "FindStutter");
        assert_eq!(default_db_path(), dir.join("stutter.db"));
    }

    #[test]
    fn validate_sid_text_accepts_valid_sids_only() {
        assert!(validate_sid_text("S-1-5-18").is_ok());
        assert!(validate_sid_text("S-1-5-21-1326781838-1725453237-3268527573-1004").is_ok());
        assert!(validate_sid_text("S-1-5-21-evil").is_err());
        assert!(validate_sid_text("S-1-5-").is_err());
        assert!(validate_sid_text("admin").is_err());
        assert!(validate_sid_text("").is_err());
    }

    #[test]
    fn path_exists_no_follow_detects_dangling_reparse_point() {
        let dir = std::env::temp_dir().join(format!("fs-symlink-meta-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let missing_target = dir.join("missing-target");
        let link = dir.join("dangling-link");
        if std::os::windows::fs::symlink_file(&missing_target, &link).is_ok() {
            assert!(std::fs::metadata(&link).is_err(), "悬空链接跟随查询应为 NotFound");
            assert!(path_exists_no_follow(&link).unwrap());
        }
        assert!(!path_exists_no_follow(&missing_target).unwrap());
        assert!(path_exists_no_follow(&dir).unwrap());
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // C1: Windows SDDL 会把内置账户 SID（如 S-1-5-21-...-500）缩写为 LA 等别名；按 ACE 取 SID 必须拿到完整数值 SID。
    #[test]
    fn sddl_well_known_sid_alias_resolves_to_full_numeric_sid() {
        let sids = sddl_ace_sids("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;LA)").unwrap();
        assert_eq!(sids.len(), 3, "{sids:?}");
        assert!(sids.iter().all(|s| s.starts_with("S-1-")), "{sids:?}");
        assert!(sids.iter().any(|s| s == "S-1-5-18"), "{sids:?}");
        assert!(sids.iter().any(|s| s == "S-1-5-32-544"), "{sids:?}");
        assert!(
            sids.iter().any(|s| s.starts_with("S-1-5-21-") && s.ends_with("-500")),
            "{sids:?}"
        );
    }

    // C1: FindStutter 目录 DACL 检查基于真实 ACE Mask 而非 SDDL 子串匹配
    #[test]
    fn dir_dacl_readonly_owner_passes_and_users_write_rejected() {
        let owner = "S-1-5-21-1326781838-1725453237-3268527573-1004";
        let ok_sddl = format!("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;{owner})");
        assert!(!sddl_dir_dacl_has_untrusted_write(&ok_sddl).unwrap());
        let gr_only = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;{owner})");
        assert!(!sddl_dir_dacl_has_untrusted_write(&gr_only).unwrap());

        let users_write = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;S-1-5-32-545)(A;;GRGX;;;{owner})");
        assert!(sddl_dir_dacl_has_untrusted_write(&users_write).unwrap());
        let users_raw_write = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00000156;;;S-1-5-32-545)";
        assert!(sddl_dir_dacl_has_untrusted_write(users_raw_write).unwrap());
        let owner_write = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GW;;;{owner})");
        assert!(sddl_dir_dacl_has_untrusted_write(&owner_write).unwrap());
        let owner_delete_child = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x40;;;{owner})");
        assert!(sddl_dir_dacl_has_untrusted_write(&owner_delete_child).unwrap());
        // GENERIC_READ 展开后的标准位不应误判为写权限
        let generic_read_expanded = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x120089;;;{owner})");
        assert!(!sddl_dir_dacl_has_untrusted_write(&generic_read_expanded).unwrap());
    }

    // C28 C1: 目录链从 FindStutter 专用目录开始，不把 ProgramData 系统根目录算进去
    #[test]
    fn trusted_dir_chain_starts_at_findstutter_and_skips_programdata_root() {
        let base = program_data_dir();
        let sub = base.join("nested").join("dir");
        let chain = build_trusted_dir_chain(&sub, &base).unwrap();
        assert_eq!(chain.len(), 3);
        assert_eq!(chain[0], base);
        assert!(!chain.iter().any(|p| paths_eq_ci(p, base.parent().unwrap())));
        assert!(build_trusted_dir_chain(base.parent().unwrap(), &base).is_err());
        assert!(verify_trusted_dir_chain(base.parent().unwrap()).is_err());
    }

    #[test]
    fn transfer_requires_elevated_admin_and_owner_files_are_never_overwritten() {
        if !current_is_elevated_admin() {
            assert!(transfer_service_owner(&default_db_path(), "S-1-5-21-1-2-3-1001").is_err());
            return;
        }
        let _guard = acl_admin_test_lock();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = program_data_dir().join(format!("unit-test-owner-{}-{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        ensure_trusted_dir_created(&dir, None).unwrap();
        let db = dir.join("stutter.db");
        std::fs::write(&db, b"x").unwrap();
        let prefs = dir.join("service_prefs.json");
        std::fs::write(&prefs, b"{}").unwrap();

        let sid_a = "S-1-5-21-1326781838-1725453237-3268527573-1004";
        let sid_b = "S-1-5-21-1326781838-1725453237-3268527573-1005";
        ensure_service_owner(&db, sid_a).unwrap();
        assert_eq!(read_service_owner_sid(&db).unwrap().as_deref(), Some(sid_a));
        assert_eq!(ipc_owner_sid(&db).as_deref(), Some(sid_a));

        // C1: 已可被其他用户写入的内容不得直接接管，拒绝后保留原权限与 owner。
        set_dacl_sddl(&prefs, "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GW;;;S-1-5-32-545)").unwrap();
        let unsafe_acl = dacl_sddl_string(&prefs).unwrap();
        assert!(ensure_service_owner(&db, sid_b).is_err());
        assert!(set_service_owner_sid(&db, sid_b).is_err());
        assert_eq!(dacl_sddl_string(&prefs).unwrap(), unsafe_acl);
        assert_eq!(read_service_owner_sid(&db).unwrap().as_deref(), Some(sid_a));
        set_dacl_sddl(&prefs, "D:P(A;;GA;;;SY)(A;;GA;;;BA)").unwrap();
        ensure_service_owner(&db, sid_b).unwrap();
        assert_eq!(read_service_owner_sid(&db).unwrap().as_deref(), Some(sid_a));
        set_service_owner_sid(&db, sid_b).unwrap();
        assert_eq!(read_service_owner_sid(&db).unwrap().as_deref(), Some(sid_a));

        let dir_acl = dacl_sddl_string(&dir).unwrap();
        assert!(dir_acl.starts_with("D:P"), "{dir_acl}");
        let dir_sids = dacl_ace_sids(&dir).unwrap();
        assert!(dir_sids.iter().any(|s| s == sid_a), "{dir_sids:?}");
        for f in [&db, &prefs] {
            let f_sids = dacl_ace_sids(f).unwrap();
            assert!(f_sids.iter().any(|s| s == sid_a), "{f_sids:?}");
            assert!(!f_sids.iter().any(|s| s == "S-1-5-32-545"), "{f_sids:?}");
        }

        // 显式管理员转移可以切换 owner
        transfer_service_owner(&db, sid_b).unwrap();
        assert_eq!(read_service_owner_sid(&db).unwrap().as_deref(), Some(sid_b));
        assert_eq!(ipc_owner_sid(&db).as_deref(), Some(sid_b));
        assert_eq!(owner_shm_sddl(&db).as_deref(), Some(format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;{sid_b})").as_str()));
        assert_eq!(owner_scoped_sddl(&db, "GRGW").as_deref(), Some(format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid_b})").as_str()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipc_owner_sid_rejects_untrusted_temp_owner_file_and_shm_helpers_none() {
        let dir = std::env::temp_dir().join(format!("fs-ipc-owner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("stutter.db");
        assert_eq!(ipc_owner_sid(&db), None);
        assert_eq!(owner_scoped_sddl(&db, "GR"), None);
        assert_eq!(owner_shm_sddl(&db), None);

        std::fs::write(service_owner_file_path(&db), "S-1-5-21-1-2-3-1004").unwrap();
        // 非受保护目录中的伪造 owner 文件 NTFS owner 非 SY/BA 或 DACL 非受保护，必须不可信
        assert_eq!(ipc_owner_sid(&db), None);
        assert_eq!(owner_scoped_sddl(&db, "GR"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn process_handle_token_info_matches_current_process() {
        let proc_handle = unsafe {
            windows::Win32::System::Threading::OpenProcess(
                windows::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                std::process::id(),
            ).unwrap()
        };
        let info = process_handle_token_info(proc_handle).unwrap();
        unsafe { let _ = windows::Win32::Foundation::CloseHandle(proc_handle); }
        assert_eq!(Some(&info.0), current_user_sid_string().as_ref());
        assert!(info.2 >= 0x1000);
    }

    #[test]
    fn write_service_data_file_rejects_unsafe_names_and_paths() {
        let db = default_db_path();
        for name in ["", ".", "..", "a/b", "a\\b", "C:evil", "a:b", "service_owner.sid"] {
            assert!(write_service_data_file(&db, name, b"x").is_err(), "name={name}");
        }
        assert!(write_service_data_file(Path::new("stutter.db"), "service_prefs.json", b"x").is_err());
    }

    // 验收 1：受保护数据库目录与文件仅 SYSTEM/管理员可写，唯一授权用户只读；附属文件与所有者记录同样受保护
    #[test]
    fn secure_service_db_path_restricts_to_owner_sid() {
        if !current_is_elevated_admin() {
            eprintln!("跳过：需要管理员/提权身份才能设置受保护目录 ACL");
            return;
        }
        let _guard = acl_admin_test_lock();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = program_data_dir().join(format!("unit-test-acl-{}-{nanos}", std::process::id()));
        let dir = base.clone();
        let db = dir.join("stutter.db");
        let _ = std::fs::remove_dir_all(&base);
        ensure_trusted_dir_created(&dir, None).unwrap();
        std::fs::write(&db, b"x").unwrap();
        let sidecar = dir.join("stutter.db-journal");
        std::fs::write(&sidecar, b"j").unwrap();
        let expected_sid = current_user_sid_string().expect("current user sid");
        set_service_owner_sid(&db, &expected_sid).unwrap();
        secure_service_db_path(&db).unwrap();
        assert_eq!(
            read_service_owner_sid(&db).unwrap().as_deref(),
            Some(expected_sid.as_str())
        );

        let dir_acl = dacl_sddl_string(&dir).unwrap();
        assert!(dir_acl.starts_with("D:P"), "{dir_acl}");
        let dir_sids = dacl_ace_sids(&dir).unwrap();
        assert!(dir_sids.iter().any(|s| s == "S-1-5-18"), "{dir_sids:?}");
        assert!(dir_sids.iter().any(|s| s == "S-1-5-32-544"), "{dir_sids:?}");
        assert!(dir_sids.iter().any(|s| s == &expected_sid), "{dir_sids:?}");
        assert!(!dir_sids.iter().any(|s| s == "S-1-5-32-545"), "{dir_sids:?}");

        for path in [&db, &sidecar] {
            let f_sids = dacl_ace_sids(path).unwrap();
            assert!(f_sids.iter().any(|s| s == "S-1-5-18") && f_sids.iter().any(|s| s == "S-1-5-32-544"), "{f_sids:?}");
            assert!(f_sids.iter().any(|s| s == &expected_sid), "{f_sids:?}");
            assert!(!f_sids.iter().any(|s| s == "S-1-5-32-545"), "{f_sids:?}");
        }

        let owner_file = service_owner_file_path(&db);
        let owner_sids = dacl_ace_sids(&owner_file).unwrap();
        assert!(owner_sids.iter().any(|s| s == "S-1-5-18") && owner_sids.iter().any(|s| s == "S-1-5-32-544"), "{owner_sids:?}");
        assert!(!owner_sids.iter().any(|s| s == &expected_sid), "所有者记录不得开放给普通用户: {owner_sids:?}");

        write_service_data_file(&db, "service_prefs.json", b"{}").unwrap();
        let prefs = dir.join("service_prefs.json");
        let prefs_sids = dacl_ace_sids(&prefs).unwrap();
        assert!(prefs_sids.iter().any(|s| s == "S-1-5-18") && prefs_sids.iter().any(|s| s == "S-1-5-32-544"), "{prefs_sids:?}");
        assert!(prefs_sids.iter().any(|s| s == &expected_sid), "{prefs_sids:?}");
        assert!(!prefs_sids.iter().any(|s| s == "S-1-5-32-545"), "{prefs_sids:?}");
        write_service_data_file(&db, "service_prefs.json", b"{\"ok\":1}").unwrap();
        assert_eq!(std::fs::read(&prefs).unwrap(), b"{\"ok\":1}");

        let other = dir.join("alias-hardlink.db");
        std::fs::hard_link(&db, &other).unwrap();
        assert!(secure_service_db_path(&db).is_err(), "多硬链接文件必须拒绝");
        let _ = std::fs::remove_file(&other);
        let _ = std::fs::remove_dir_all(&base);
    }
}
