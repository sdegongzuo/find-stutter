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


/// 受保护的机器级数据目录：%ProgramData%\FindStutter
pub fn program_data_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("FindStutter")
}

pub fn default_db_path() -> PathBuf {
    program_data_dir().join("stutter.db")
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
    use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
    };
    use windows::Win32::System::Threading::{
        GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };
    use windows::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
    use windows::core::{PWSTR, w};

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
            let mut out = PWSTR::null();
            ConvertSidToStringSidW(user.User.Sid, &mut out).ok()?;
            let text = out.to_string().ok();
            let _ = LocalFree(Some(HLOCAL(out.0.cast())));
            text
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

    /// 交互登录用户 SID：普通进程返回自身用户；SYSTEM 服务返回当前控制台会话登录用户。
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

    /// 生成受保护 DACL：SYSTEM、Administrators 完全控制，当前交互用户按给定权限访问。
    pub fn user_pipe_sddl(user_rights: &str) -> Option<String> {
        let sid = interactive_user_sid_string()?;
        Some(format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;{user_rights};;;{sid})"
        ))
    }

    /// 生成共享内存 SDDL：SYSTEM、Administrators 完全控制，交互用户只读。
    pub fn user_shm_sddl() -> Option<String> {
        let sid = interactive_user_sid_string()?;
        Some(format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;{sid})"))
    }

    pub fn current_user_sddl_wide() -> Vec<u16> {
        let sid = current_user_sid_string().unwrap_or_default();
        wide(&format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})"
        ))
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
            if LookupPrivilegeValueW(None, windows::core::PCWSTR(wname.as_ptr()), &mut luid).is_ok() {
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

    pub fn set_dacl_sddl(path: &Path, sddl: &str) -> anyhow::Result<()> {
        use windows::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SE_FILE_OBJECT, SetNamedSecurityInfoW,
            SDDL_REVISION_1,
        };
        use windows::Win32::Security::{
            DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
            PSECURITY_DESCRIPTOR,
        };
        let w = wide(sddl);
        let wpath = wide(&path.to_string_lossy());
        unsafe {
            let mut sd = PSECURITY_DESCRIPTOR::default();
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                windows::core::PCWSTR(w.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )?;
            let mut present = windows::core::BOOL(0);
            let mut dacl: *mut windows::Win32::Security::ACL = std::ptr::null_mut();
            let mut defaulted = windows::core::BOOL(0);
            let parsed = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
            let result = if parsed.is_ok() && present.as_bool() && !dacl.is_null() {
                SetNamedSecurityInfoW(
                    windows::core::PCWSTR(wpath.as_ptr()),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    None,
                    None,
                    Some(dacl),
                    None,
                )
            } else {
                windows::Win32::Foundation::WIN32_ERROR(1338)
            };
            let _ = LocalFree(Some(HLOCAL(sd.0)));
            anyhow::ensure!(result.0 == 0, "设置 ACL 失败: {}", result.0);
        }
        Ok(())
    }

    /// 读取文件/目录当前 DACL 的 SDDL 文本，用于验收测试普通用户是否被限制为只读
    pub fn dacl_sddl_string(path: &Path) -> anyhow::Result<String> {
        use windows::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
            SE_FILE_OBJECT, SDDL_REVISION_1,
        };
        use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
        let wpath = wide(&path.to_string_lossy());
        unsafe {
            let mut sd = PSECURITY_DESCRIPTOR::default();
            let err = GetNamedSecurityInfoW(
                windows::core::PCWSTR(wpath.as_ptr()),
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
        use windows::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
        use windows::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
        let wpath = wide(&path.to_string_lossy());
        unsafe {
            let mut owner = windows::Win32::Security::PSID::default();
            let mut sd = PSECURITY_DESCRIPTOR::default();
            let err = GetNamedSecurityInfoW(
                windows::core::PCWSTR(wpath.as_ptr()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                Some(&mut owner),
                None,
                None,
                None,
                &mut sd,
            );
            anyhow::ensure!(err.0 == 0, "读取所有者失败: {}", err.0);
            let mut out = PWSTR::null();
            ConvertSidToStringSidW(owner, &mut out)?;
            let text = out.to_string().unwrap_or_default();
            let _ = LocalFree(Some(HLOCAL(out.0.cast())));
            let _ = LocalFree(Some(HLOCAL(sd.0)));
            Ok(text)
        }
    }

    pub(crate) fn ensure_single_hardlink(path: &Path) -> anyhow::Result<()> {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_DELETE,
            FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING,
            BY_HANDLE_FILE_INFORMATION,
        };
        let wpath = wide(&path.to_string_lossy());
        unsafe {
            let h = CreateFileW(
                windows::core::PCWSTR(wpath.as_ptr()),
                0x80, // FILE_READ_ATTRIBUTES
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                None,
            )?;
            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            let res = GetFileInformationByHandle(h, &mut info);
            let _ = CloseHandle(h);
            res?;
            anyhow::ensure!(
                info.nNumberOfLinks <= 1,
                "数据库文件存在多个硬链接，拒绝打开"
            );
            anyhow::ensure!(
                info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0,
                "数据库文件是重解析点，拒绝打开"
            );
        }
        Ok(())
    }

    fn is_privileged_owner(sid: &str) -> bool {
        matches!(sid, "S-1-5-18" | "S-1-5-32-544")
    }

    fn file_is_reparse(path: &Path) -> anyhow::Result<bool> {
        use std::os::windows::fs::MetadataExt;
        use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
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

    fn verify_trusted_dir_chain(dir: &Path) -> anyhow::Result<()> {
        use std::os::windows::fs::MetadataExt;
        use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        let base = program_data_dir();
        let trusted_root = base
            .parent()
            .ok_or_else(|| anyhow::anyhow!("无法确定受保护数据目录的上级目录"))?;
        let mut chain = Vec::new();
        let mut cur = Some(dir);
        while let Some(p) = cur {
            if p.as_os_str().is_empty() {
                break;
            }
            chain.push(p.to_path_buf());
            if paths_eq_ci(p, trusted_root) {
                break;
            }
            cur = p.parent();
        }
        anyhow::ensure!(
            chain.last().is_some_and(|p| paths_eq_ci(p, trusted_root)),
            "数据库目录不在可信目录链下: {}",
            dir.display()
        );
        for p in chain.iter().rev() {
            match std::fs::symlink_metadata(p) {
                Ok(m) => {
                    anyhow::ensure!(
                        m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0,
                        "拒绝重解析目录 {}",
                        p.display()
                    );
                    anyhow::ensure!(m.is_dir(), "路径不是目录: {}", p.display());
                    let owner = owner_sid_string(p)?;
                    anyhow::ensure!(
                        is_privileged_owner(&owner),
                        "目录所有者不是 SYSTEM/管理员（{}: {owner}），拒绝使用",
                        p.display()
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    fn ensure_trusted_dir_created(dir: &Path) -> anyhow::Result<()> {
        use std::path::Component;
        use std::os::windows::fs::MetadataExt;
        use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        let base = program_data_dir();
        verify_trusted_dir_chain(dir)?;
        let trusted_root = base
            .parent()
            .ok_or_else(|| anyhow::anyhow!("无法确定受保护数据目录的上级目录"))?;
        let start_count = trusted_root.components().count();
        let mut cur = trusted_root.to_path_buf();
        for comp in dir.components().skip(start_count) {
            let Component::Normal(part) = comp else {
                anyhow::bail!("数据库目录包含非法路径片段: {}", dir.display());
            };
            cur.push(part);
            match std::fs::symlink_metadata(&cur) {
                Ok(m) => {
                    anyhow::ensure!(
                        m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0,
                        "拒绝重解析目录 {}",
                        cur.display()
                    );
                    anyhow::ensure!(m.is_dir(), "路径不是目录: {}", cur.display());
                    let owner = owner_sid_string(&cur)?;
                    anyhow::ensure!(
                        is_privileged_owner(&owner),
                        "目录所有者不是 SYSTEM/管理员（{}: {owner}），拒绝使用",
                        cur.display()
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    std::fs::create_dir(&cur)?;
                    let owner = owner_sid_string(&cur)?;
                    anyhow::ensure!(
                        is_privileged_owner(&owner),
                        "新建目录所有者不可信（{}: {owner}），拒绝使用",
                        cur.display()
                    );
                }
                Err(e) => return Err(e.into()),
            }
        }
        verify_trusted_dir_chain(dir)
    }

    fn verify_trusted_file_for_acl(path: &Path) -> anyhow::Result<()> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        anyhow::ensure!(meta.is_file(), "路径不是普通文件: {}", path.display());
        anyhow::ensure!(!file_is_reparse(path)?, "文件是重解析点，拒绝处理: {}", path.display());
        ensure_single_hardlink(path)?;
        let owner = owner_sid_string(path)?;
        anyhow::ensure!(
            is_privileged_owner(&owner),
            "文件所有者不是 SYSTEM/管理员（{}: {owner}），拒绝处理",
            path.display()
        );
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

    pub(crate) fn validate_sid_text(sid: &str) -> anyhow::Result<()> {
        let t = sid.trim();
        anyhow::ensure!(
            t.starts_with("S-1-")
                && t.len() <= 184
                && t.bytes().skip(1).all(|b| b.is_ascii_digit() || b == b'-'),
            "无效的用户 SID"
        );
        Ok(())
    }

    fn replace_file_atomic(src: &Path, dst: &Path) -> anyhow::Result<()> {
        use windows::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };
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

    /// 读取已记录的数据所有者 SID；文件必须受保护、单硬链接且非重解析点
    pub fn read_service_owner_sid(db_path: &Path) -> anyhow::Result<Option<String>> {
        let path = service_owner_file_path(db_path);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        verify_trusted_file_for_acl(&path)?;
        let raw = std::fs::read_to_string(&path)?;
        let sid = raw.trim().to_string();
        validate_sid_text(&sid)?;
        Ok(Some(sid))
    }

    fn write_service_owner_sid(db_path: &Path, sid: &str) -> anyhow::Result<()> {
        use std::io::Write;
        validate_sid_text(sid)?;
        let dir = db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| anyhow::anyhow!("数据库路径缺少目录"))?;
        let path = service_owner_file_path(db_path);
        if path.exists() {
            verify_trusted_file_for_acl(&path)?;
        }
        let tmp = dir.join(format!("service_owner-{}.tmp", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        let result = (|| -> anyhow::Result<()> {
            file.write_all(sid.as_bytes())?;
            file.sync_all()?;
            drop(file);
            set_dacl_sddl(&tmp, "D:P(A;;GA;;;SY)(A;;GA;;;BA)")?;
            verify_trusted_file_for_acl(&tmp)?;
            replace_file_atomic(&tmp, &path)?;
            set_dacl_sddl(&path, "D:P(A;;GA;;;SY)(A;;GA;;;BA)")?;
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
        let mut dir_sddl = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)".to_string();
        if let Some(sid) = owner_sid {
            dir_sddl.push_str(&format!("(A;OICI;GRGX;;;{sid})"));
        }
        set_dacl_sddl(dir, &dir_sddl)?;
        let mut file_sddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)".to_string();
        if let Some(sid) = owner_sid {
            file_sddl.push_str(&format!("(A;;GR;;;{sid})"));
        }
        if db_path.exists() {
            set_dacl_sddl(db_path, &file_sddl)?;
        }
        for sidecar in db_sidecars(db_path) {
            if sidecar.exists() {
                set_dacl_sddl(&sidecar, &file_sddl)?;
            }
        }
        let prefs = dir.join("service_prefs.json");
        if prefs.exists() {
            let mut prefs_sddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)".to_string();
            if let Some(sid) = owner_sid {
                prefs_sddl.push_str(&format!("(A;;GR;;;{sid})"));
            }
            set_dacl_sddl(&prefs, &prefs_sddl)?;
        }
        Ok(())
    }

    /// 为受保护的数据库记录唯一授权用户（SID）：已有其他所有者时拒绝
    pub fn ensure_service_owner(db_path: &Path, sid: &str) -> anyhow::Result<()> {
        use std::path::Component;
        validate_sid_text(sid)?;
        let db = validate_service_db_location(db_path)?;
        let dir = db
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| anyhow::anyhow!("数据库路径缺少目录"))?;
        for comp in dir.components() {
            anyhow::ensure!(!matches!(comp, Component::ParentDir), "数据库目录含非法路径");
        }
        verify_trusted_dir_chain(dir)?;
        for file in std::iter::once(db.as_path()).chain(db_sidecars(&db).iter().map(|p| p.as_path())) {
            verify_trusted_file_for_acl(file)?;
        }
        match read_service_owner_sid(&db)? {
            Some(existing) if existing == sid => {
                apply_secure_acls(&db, Some(sid))?;
                Ok(())
            }
            Some(existing) => anyhow::bail!("数据目录已属于其他用户（{existing}），拒绝授权 {sid}"),
            None => {
                enable_privilege("SeTakeOwnershipPrivilege");
                enable_privilege("SeRestorePrivilege");
                write_service_owner_sid(&db, sid)?;
                apply_secure_acls(&db, Some(sid))?;
                Ok(())
            }
        }
    }

    /// 安装程序在管理员上下文写入指定交互用户的 SID（支持标准用户经 UAC 由管理员账户提权安装的场景）。
    pub fn set_service_owner_sid(db_path: &Path, sid: &str) -> anyhow::Result<()> {
        validate_sid_text(sid)?;
        anyhow::ensure!(
            process_is_elevated(std::process::id()),
            "设置数据所有者需要管理员身份"
        );
        let db = validate_service_db_location(db_path)?;
        let dir = db
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| anyhow::anyhow!("数据库路径缺少目录"))?;
        verify_trusted_dir_chain(dir)?;
        if read_service_owner_sid(&db)?.is_some() {
            verify_trusted_file_for_acl(&service_owner_file_path(&db))?;
        }
        for file in std::iter::once(db.as_path()).chain(db_sidecars(&db).iter().map(|p| p.as_path())) {
            verify_trusted_file_for_acl(file)?;
        }
        enable_privilege("SeTakeOwnershipPrivilege");
        enable_privilege("SeRestorePrivilege");
        write_service_owner_sid(&db, sid)?;
        apply_secure_acls(&db, Some(sid))?;
        Ok(())
    }

    /// 在受保护的数据库目录内原子写入服务附属文件：独占创建随机临时文件、拒绝重解析点与多硬链接。
    pub fn write_service_data_file(db_path: &Path, name: &str, bytes: &[u8]) -> anyhow::Result<()> {
        use std::io::Write;
        anyhow::ensure!(
            !name.is_empty()
                && !name.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|'])
                && name != "."
                && name != "..",
            "非法服务文件名"
        );
        let db = validate_service_db_location(db_path)?;
        let dir = db
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| anyhow::anyhow!("数据库路径缺少目录"))?;
        ensure_trusted_dir_created(dir)?;
        let target = dir.join(name);
        if target.exists() {
            verify_trusted_file_for_acl(&target)?;
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = dir.join(format!(".{name}.{}.{nanos}.tmp", std::process::id()));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        let result = (|| -> anyhow::Result<()> {
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            anyhow::ensure!(!file_is_reparse(&tmp)?, "临时文件是重解析点");
            ensure_single_hardlink(&tmp)?;
            verify_trusted_file_for_acl(&tmp)?;
            replace_file_atomic(&tmp, &target)?;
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
        // 在创建任何目录或修改 ACL 之前，先验证现有目录链所有者与重解析点
        let base = program_data_dir();
        let trusted_root = base
            .parent()
            .ok_or_else(|| anyhow::anyhow!("无法确定受保护数据目录的上级目录"))?;
        verify_trusted_dir_chain(trusted_root)?;
        let existing_owner = read_service_owner_sid(&db)?;
        // 把 owner file 所在目录也纳入尚未创建时的验证；存在时才读取 owner
        ensure_trusted_dir_created(dir)?;
        let owner_sid = existing_owner.clone().or_else(interactive_user_sid_string);
        // 先验证所有将被修改 ACL 的对象身份，任何一项不可信都直接拒绝且不改 ACL
        if db.exists() {
            verify_trusted_file_for_acl(&db)?;
        }
        for sidecar in db_sidecars(&db) {
            if sidecar.exists() {
                verify_trusted_file_for_acl(&sidecar)?;
            }
        }
        let prefs = dir.join("service_prefs.json");
        if prefs.exists() {
            verify_trusted_file_for_acl(&prefs)?;
        }
        if let Some(sid) = owner_sid.as_deref() {
            validate_sid_text(sid)?;
        }
        apply_secure_acls(&db, owner_sid.as_deref())?;
        if existing_owner.is_none()
            && let Some(sid) = owner_sid.as_deref()
        {
            write_service_owner_sid(&db, sid)?;
        }
        Ok(())
    }

    // 编译期确认 w! 宏可用（保留给后续管道 SDDL 构造使用）
    #[allow(dead_code)]
    fn _w_marker() -> windows::core::PCWSTR {
        w!("SY")
    }
}

#[cfg(windows)]
pub use win::*;

#[cfg(all(test, windows))]
mod tests {
    use super::*;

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
    fn validate_sid_text_accepts_valid_sids_only() {
        assert!(validate_sid_text("S-1-5-18").is_ok());
        assert!(validate_sid_text("S-1-5-21-1326781838-1725453237-3268527573-1004").is_ok());
        assert!(validate_sid_text("S-1-5-21-evil").is_err());
        assert!(validate_sid_text("admin").is_err());
        assert!(validate_sid_text("").is_err());
    }

    #[test]
    fn write_service_data_file_rejects_unsafe_names_and_paths() {
        let db = default_db_path();
        for name in ["", ".", "..", "a/b", "a\\b", "C:evil", "a:b"] {
            assert!(write_service_data_file(&db, name, b"x").is_err(), "name={name}");
        }
        assert!(write_service_data_file(Path::new("stutter.db"), "service_prefs.json", b"x").is_err());
    }

    // 验收 1：受保护数据库目录与文件仅 SYSTEM/管理员可写，唯一授权用户只读；附属文件与所有者记录同样受保护
    #[test]
    fn secure_service_db_path_restricts_to_owner_sid() {
        if !process_is_elevated(std::process::id()) {
            eprintln!("跳过：需要管理员/提权身份才能设置受保护目录 ACL");
            return;
        }
        let base = program_data_dir().join(format!("unit-test-acl-{}", std::process::id()));
        let dir = base.clone();
        let db = dir.join("stutter.db");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&db, b"x").unwrap();
        let sidecar = dir.join("stutter.db-journal");
        std::fs::write(&sidecar, b"j").unwrap();
        let expected_sid = interactive_user_sid_string().expect("interactive user sid");
        secure_service_db_path(&db).unwrap();
        assert_eq!(
            read_service_owner_sid(&db).unwrap().as_deref(),
            Some(expected_sid.as_str())
        );

        let dir_acl = dacl_sddl_string(&dir).unwrap();
        let has_owner = |sddl: &str| {
            sddl.contains(&expected_sid)
                || (expected_sid.ends_with("-500") && sddl.contains(";;;LA)"))
        };
        assert!(dir_acl.contains("SY"), "{dir_acl}");
        assert!(dir_acl.contains("BA"), "{dir_acl}");
        assert!(has_owner(&dir_acl), "{dir_acl}");
        assert!(!dir_acl.contains(";;;BU"), "不得再授权整个 Users 组: {dir_acl}");
        assert!(!dir_acl.contains("S-1-5-32-545"), "{dir_acl}");

        for path in [&db, &sidecar] {
            let file_acl = dacl_sddl_string(path).unwrap();
            assert!(file_acl.contains("SY") && file_acl.contains("BA"), "{file_acl}");
            assert!(has_owner(&file_acl), "{file_acl}");
            assert!(!file_acl.contains(";;;BU"), "{file_acl}");
            assert!(!file_acl.contains("S-1-5-32-545"), "{file_acl}");
        }

        let owner_file = service_owner_file_path(&db);
        let owner_acl = dacl_sddl_string(&owner_file).unwrap();
        assert!(owner_acl.contains("SY") && owner_acl.contains("BA"), "{owner_acl}");
        assert!(!owner_acl.contains(&expected_sid), "所有者记录不得开放给普通用户: {owner_acl}");
        assert!(!owner_acl.contains(";;;BU"), "{owner_acl}");

        write_service_data_file(&db, "service_prefs.json", b"{}").unwrap();
        let prefs = dir.join("service_prefs.json");
        let prefs_acl = dacl_sddl_string(&prefs).unwrap();
        assert!(prefs_acl.contains("SY") && prefs_acl.contains("BA"), "{prefs_acl}");
        assert!(has_owner(&prefs_acl), "{prefs_acl}");
        assert!(!prefs_acl.contains(";;;BU"), "{prefs_acl}");
        write_service_data_file(&db, "service_prefs.json", b"{\"ok\":1}").unwrap();
        assert_eq!(std::fs::read(&prefs).unwrap(), b"{\"ok\":1}");

        let other = program_data_dir().join(format!("unit-test-alias-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&other);
        std::fs::hard_link(&db, &other).unwrap();
        assert!(secure_service_db_path(&db).is_err(), "多硬链接文件必须拒绝");
        let _ = std::fs::remove_file(&other);
        let _ = std::fs::remove_dir_all(&base);
    }
}
