//! In-process SSH server for tests. It accepts any password, runs a real `bash` or `dash` as the
//! login shell on a real pty (shell requests) or as `$SHELL -c` without a pty (exec requests), and
//! uses a scratch HOME that is removed on drop. No system sshd and no network beyond 127.0.0.1.
#![allow(dead_code)]

use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    net::SocketAddr,
    os::{
        fd::{FromRawFd, OwnedFd},
        unix::process::{CommandExt, ExitStatusExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use russh::{
    Channel, ChannelId, Sig,
    keys::{Algorithm, PrivateKey, PublicKey},
    server::{self, Auth, Msg, Session},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shell {
    Bash,
    Dash,
    Zsh,
}

impl Shell {
    pub fn path(self) -> &'static str {
        let candidates: &[&str] = match self {
            Shell::Bash => &["/usr/bin/bash", "/bin/bash"],
            Shell::Dash => &["/usr/bin/dash", "/bin/dash"],
            Shell::Zsh => &["/usr/bin/zsh", "/bin/zsh"],
        };
        candidates
            .iter()
            .find(|path| Path::new(path).exists())
            .unwrap_or_else(|| panic!("{self:?} is not installed"))
    }

    fn login_name(self) -> &'static str {
        match self {
            Shell::Bash => "-bash",
            Shell::Dash => "-dash",
            Shell::Zsh => "-zsh",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Options {
    pub shell: Shell,
    /// Shell code written to the login profile of the scratch HOME.
    pub profile: String,
    /// Number of session channels the server accepts; later ones are refused.
    pub max_channels: usize,
    /// Also offer an ECDSA host key, next to the Ed25519 one.
    pub ecdsa_host_key: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            shell: Shell::Bash,
            profile: String::new(),
            max_channels: usize::MAX,
            ecdsa_host_key: false,
        }
    }
}

struct Shared {
    options: Options,
    home: PathBuf,
    pids: Mutex<Vec<i32>>,
    opened: AtomicUsize,
}

pub struct FakeSsh {
    pub addr: SocketAddr,
    pub home: PathBuf,
    pub host_key: PublicKey,
    pub ecdsa_host_key: Option<PublicKey>,
    shared: Arc<Shared>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl FakeSsh {
    pub async fn start(options: Options) -> Self {
        let home = std::env::temp_dir().join(format!(
            "ssh-mcp-it-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(home.join(".ssh")).unwrap();
        for name in [".bash_profile", ".profile", ".zprofile"] {
            fs::write(home.join(name), format!("{}\n", options.profile)).unwrap();
        }
        // Without this file an interactive zsh asks to create one.
        fs::write(home.join(".zshrc"), "").unwrap();
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let host_key = key.public_key().clone();
        let mut config = server::Config::default();
        let ecdsa = options.ecdsa_host_key.then(|| {
            PrivateKey::random(
                &mut rand::rng(),
                Algorithm::Ecdsa {
                    curve: russh::keys::EcdsaCurve::NistP256,
                },
            )
            .unwrap()
        });
        let ecdsa_host_key = ecdsa.as_ref().map(|key| key.public_key().clone());
        config.keys = vec![key];
        config.keys.extend(ecdsa);
        config.auth_rejection_time = std::time::Duration::from_millis(1);
        config.inactivity_timeout = Some(std::time::Duration::from_secs(3600));
        let config = Arc::new(config);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shared = Arc::new(Shared {
            options,
            home: home.clone(),
            pids: Mutex::new(Vec::new()),
            opened: AtomicUsize::new(0),
        });
        let task_shared = shared.clone();
        let accept_task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let handler = Conn {
                    shared: task_shared.clone(),
                    channels: HashMap::new(),
                };
                let config = config.clone();
                tokio::spawn(async move {
                    if let Ok(session) = server::run_stream(config, stream, handler).await {
                        let _ = session.await;
                    }
                });
            }
        });
        Self {
            addr,
            home,
            host_key,
            ecdsa_host_key,
            shared,
            accept_task,
        }
    }

    /// Records the host key in the scratch HOME the way the user would after verifying it.
    pub fn trust_host_key(&self) {
        self.trust(&self.host_key);
    }

    /// Records only the ECDSA host key; the server must have been started with one.
    pub fn trust_ecdsa_host_key(&self) {
        self.trust(
            self.ecdsa_host_key
                .as_ref()
                .expect("server has no ECDSA host key"),
        );
    }

    fn trust(&self, key: &PublicKey) {
        russh::keys::known_hosts::learn_known_hosts_path(
            &self.addr.ip().to_string(),
            self.addr.port(),
            key,
            self.home.join(".ssh/known_hosts"),
        )
        .unwrap();
    }

    /// Live processes started for sessions of this server.
    pub fn live_pids(&self) -> Vec<i32> {
        self.shared
            .pids
            .lock()
            .unwrap()
            .iter()
            .copied()
            .filter(|pid| unsafe { libc::kill(-*pid, 0) } == 0)
            .collect()
    }
}

impl Drop for FakeSsh {
    fn drop(&mut self) {
        self.accept_task.abort();
        for pid in self.shared.pids.lock().unwrap().iter() {
            unsafe {
                libc::kill(-*pid, libc::SIGKILL);
                libc::kill(*pid, libc::SIGKILL);
            }
        }
        let _ = fs::remove_dir_all(&self.home);
    }
}

struct PtyRequest {
    term: String,
    cols: u16,
    rows: u16,
}

#[derive(Default)]
struct Chan {
    pty: Option<PtyRequest>,
    stdin: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
    pid: Option<i32>,
}

struct Conn {
    shared: Arc<Shared>,
    channels: HashMap<ChannelId, Chan>,
}

fn base_command(shared: &Shared, shell: Shell) -> Command {
    let mut command = Command::new(shell.path());
    command
        .env_clear()
        .env("HOME", &shared.home)
        .env("SHELL", shell.path())
        .env("USER", "tester")
        .env("LOGNAME", "tester")
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("LANG", "C.UTF-8")
        .current_dir(&shared.home);
    command
}

fn sig_from_number(number: i32) -> Sig {
    match number {
        libc::SIGTERM => Sig::TERM,
        libc::SIGKILL => Sig::KILL,
        libc::SIGINT => Sig::INT,
        libc::SIGHUP => Sig::HUP,
        libc::SIGQUIT => Sig::QUIT,
        libc::SIGABRT => Sig::ABRT,
        libc::SIGPIPE => Sig::PIPE,
        other => Sig::Custom(other.to_string()),
    }
}

fn signal_number(signal: &Sig) -> Option<i32> {
    match signal {
        Sig::TERM => Some(libc::SIGTERM),
        Sig::KILL => Some(libc::SIGKILL),
        Sig::INT => Some(libc::SIGINT),
        Sig::HUP => Some(libc::SIGHUP),
        _ => None,
    }
}

impl Conn {
    fn spawn_pty_shell(&mut self, channel: ChannelId, session: &Session) -> std::io::Result<()> {
        let pty = self.channels.get(&channel).and_then(|c| c.pty.as_ref());
        let (term, cols, rows) = match pty {
            Some(pty) => (pty.term.clone(), pty.cols, pty.rows),
            None => ("dumb".to_owned(), 80, 24),
        };
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let (mut master_fd, mut slave_fd) = (0, 0);
        let rc = unsafe {
            libc::openpty(
                &mut master_fd,
                &mut slave_fd,
                std::ptr::null_mut(),
                std::ptr::null(),
                &size,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let master = unsafe { OwnedFd::from_raw_fd(master_fd) };
        let slave = unsafe { OwnedFd::from_raw_fd(slave_fd) };
        let shell = self.shared.options.shell;
        let mut command = base_command(&self.shared, shell);
        command
            .arg0(shell.login_name())
            .env("TERM", term)
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave));
        unsafe {
            command.pre_exec(|| {
                libc::setsid();
                libc::ioctl(0, libc::TIOCSCTTY as _, 0);
                Ok(())
            });
        }
        let mut child = command.spawn()?;
        drop(command);
        let pid = child.id() as i32;
        self.shared.pids.lock().unwrap().push(pid);

        let (stdin_tx, mut stdin_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let mut writer = fs::File::from(master.try_clone()?);
        std::thread::spawn(move || {
            while let Some(bytes) = stdin_rx.blocking_recv() {
                if writer.write_all(&bytes).is_err() {
                    break;
                }
            }
        });
        let mut reader = fs::File::from(master);
        let handle = session.handle();
        let runtime = tokio::runtime::Handle::current();
        std::thread::spawn(move || {
            let mut buf = [0_u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let data = buf[..n].to_vec();
                        if runtime.block_on(handle.data(channel, data)).is_err() {
                            break;
                        }
                    }
                }
            }
            let status = child.wait().ok().and_then(|s| s.code()).unwrap_or(255);
            runtime.block_on(async {
                let _ = handle.exit_status_request(channel, status as u32).await;
                let _ = handle.eof(channel).await;
                let _ = handle.close(channel).await;
            });
        });
        let chan = self.channels.entry(channel).or_default();
        chan.stdin = Some(stdin_tx);
        chan.pid = Some(pid);
        Ok(())
    }

    fn spawn_exec(
        &mut self,
        channel: ChannelId,
        line: &str,
        session: &Session,
    ) -> std::io::Result<()> {
        let shell = self.shared.options.shell;
        let mut command = tokio::process::Command::from(base_command(&self.shared, shell));
        command
            .arg("-c")
            .arg(line)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        unsafe {
            command.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let mut child = command.spawn()?;
        let pid = child.id().unwrap_or(0) as i32;
        self.shared.pids.lock().unwrap().push(pid);
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let (stdin_tx, mut stdin_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            while let Some(bytes) = stdin_rx.recv().await {
                if stdin.write_all(&bytes).await.is_err() {
                    break;
                }
            }
        });
        let handle = session.handle();
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let out = {
                let handle = handle.clone();
                async move {
                    let mut buf = [0_u8; 4096];
                    while let Ok(n) = stdout.read(&mut buf).await {
                        if n == 0 || handle.data(channel, buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                }
            };
            let err = {
                let handle = handle.clone();
                async move {
                    let mut buf = [0_u8; 4096];
                    while let Ok(n) = stderr.read(&mut buf).await {
                        if n == 0
                            || handle
                                .extended_data(channel, 1, buf[..n].to_vec())
                                .await
                                .is_err()
                        {
                            break;
                        }
                    }
                }
            };
            tokio::join!(out, err);
            if let Ok(status) = child.wait().await {
                match (status.code(), status.signal()) {
                    (Some(code), _) => {
                        let _ = handle.exit_status_request(channel, code as u32).await;
                    }
                    (None, Some(signal)) => {
                        let _ = handle
                            .exit_signal_request(
                                channel,
                                sig_from_number(signal),
                                false,
                                String::new(),
                                String::new(),
                            )
                            .await;
                    }
                    _ => {}
                }
            }
            let _ = handle.eof(channel).await;
            let _ = handle.close(channel).await;
        });
        let chan = self.channels.entry(channel).or_default();
        chan.stdin = Some(stdin_tx);
        chan.pid = Some(pid);
        Ok(())
    }
}

impl server::Handler for Conn {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.shared.opened.fetch_add(1, Ordering::SeqCst) >= self.shared.options.max_channels {
            reply
                .reject(russh::ChannelOpenFailure::ResourceShortage)
                .await;
            return Ok(());
        }
        self.channels.insert(channel.id(), Chan::default());
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.entry(channel).or_default().pty = Some(PtyRequest {
            term: term.to_owned(),
            cols: col_width as u16,
            rows: row_height as u16,
        });
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        match self.spawn_pty_shell(channel, session) {
            Ok(()) => session.channel_success(channel)?,
            Err(_) => session.channel_failure(channel)?,
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let line = String::from_utf8_lossy(data).into_owned();
        match self.spawn_exec(channel, &line, session) {
            Ok(()) => session.channel_success(channel)?,
            Err(_) => session.channel_failure(channel)?,
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(stdin) = self.channels.get(&channel).and_then(|c| c.stdin.as_ref()) {
            let _ = stdin.send(data.to_vec());
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // An exec channel's stdin ends here; a pty shell keeps running until the channel closes.
        if let Some(chan) = self.channels.get_mut(&channel)
            && chan.pty.is_none()
        {
            chan.stdin = None;
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(chan) = self.channels.remove(&channel)
            && chan.pty.is_some()
            && let Some(pid) = chan.pid
        {
            unsafe { libc::kill(-pid, libc::SIGHUP) };
        }
        Ok(())
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: Sig,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let (Some(pid), Some(number)) = (
            self.channels.get(&channel).and_then(|c| c.pid),
            signal_number(&signal),
        ) {
            unsafe { libc::kill(pid, number) };
        }
        Ok(())
    }
}

impl Drop for Conn {
    /// Like a real server: when the connection ends, the shells on a pty get a hangup.
    fn drop(&mut self) {
        for chan in self.channels.values() {
            if let (Some(pid), true) = (chan.pid, chan.pty.is_some()) {
                unsafe { libc::kill(-pid, libc::SIGHUP) };
            }
        }
    }
}
