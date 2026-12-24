#![cfg(unix)]
//! Checks the in-process SSH server itself: a real shell on a real pty, exec without a pty, a slow
//! login profile, a channel limit, and cleanup of the scratch HOME.

mod support;

use std::{sync::Arc, time::Duration};

use russh::{ChannelMsg, client, keys::PublicKeyOrCertificate};
use support::{FakeSsh, Options, Shell};

struct AcceptAll;

impl client::Handler for AcceptAll {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

async fn connect(server: &FakeSsh) -> client::Handle<AcceptAll> {
    let config = Arc::new(client::Config::default());
    let mut handle = client::connect(config, server.addr, AcceptAll)
        .await
        .unwrap();
    let auth = handle.authenticate_password("tester", "x").await.unwrap();
    assert!(auth.success());
    handle
}

/// Reads a channel until `needle` appears or `wait` passes; returns everything read.
async fn read_until(
    channel: &mut russh::Channel<client::Msg>,
    needle: &str,
    wait: Duration,
) -> String {
    let mut text = String::new();
    let deadline = tokio::time::Instant::now() + wait;
    while !text.contains(needle) {
        match tokio::time::timeout_at(deadline, channel.wait()).await {
            Ok(Some(ChannelMsg::Data { data })) => text.push_str(&String::from_utf8_lossy(&data)),
            Ok(Some(_)) => {}
            _ => break,
        }
    }
    text
}

async fn shell_on_pty(shell: Shell) {
    let server = FakeSsh::start(Options {
        shell,
        ..Options::default()
    })
    .await;
    let home = server.home.clone();
    let handle = connect(&server).await;
    let mut channel = handle.channel_open_session().await.unwrap();
    channel
        .request_pty(true, "xterm", 120, 40, 0, 0, &[])
        .await
        .unwrap();
    channel.request_shell(true).await.unwrap();
    channel
        .data(&b"[ -t 0 ] && echo tty-$((6*7)); echo home=$HOME; stty size\n"[..])
        .await
        .unwrap();
    let text = read_until(&mut channel, "40 120", Duration::from_secs(10)).await;
    assert!(text.contains("tty-42"), "{text:?}");
    assert!(
        text.contains(&format!("home={}", home.display())),
        "{text:?}"
    );
    drop(channel);
    drop(handle);
    drop(server);
    assert!(!home.exists(), "scratch HOME must be removed");
}

#[tokio::test]
async fn bash_runs_on_a_real_pty() {
    shell_on_pty(Shell::Bash).await;
}

#[tokio::test]
async fn dash_runs_on_a_real_pty() {
    shell_on_pty(Shell::Dash).await;
}

#[tokio::test]
async fn exec_has_no_pty_and_reports_the_exit_status() {
    let server = FakeSsh::start(Options::default()).await;
    let handle = connect(&server).await;
    let mut channel = handle.channel_open_session().await.unwrap();
    channel
        .exec(
            true,
            "if [ -t 0 ]; then echo pty; else echo nopty; fi; echo err >&2; exit 7",
        )
        .await
        .unwrap();
    let mut out = String::new();
    let mut status = None;
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                out.push_str(&String::from_utf8_lossy(&data))
            }
            ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
            _ => {}
        }
    }
    assert!(out.contains("nopty") && out.contains("err"), "{out:?}");
    assert_eq!(status, Some(7));
}

#[tokio::test]
async fn login_profile_runs_before_the_first_command() {
    let server = FakeSsh::start(Options {
        profile: "sleep 2; echo PROFILE_DONE".into(),
        ..Options::default()
    })
    .await;
    let handle = connect(&server).await;
    let mut channel = handle.channel_open_session().await.unwrap();
    channel
        .request_pty(true, "xterm", 80, 24, 0, 0, &[])
        .await
        .unwrap();
    channel.request_shell(true).await.unwrap();
    let started = std::time::Instant::now();
    let text = read_until(&mut channel, "PROFILE_DONE", Duration::from_secs(10)).await;
    assert!(text.contains("PROFILE_DONE") && started.elapsed() >= Duration::from_secs(2));
}

#[tokio::test]
async fn channels_over_the_limit_are_refused() {
    let server = FakeSsh::start(Options {
        max_channels: 1,
        ..Options::default()
    })
    .await;
    let handle = connect(&server).await;
    let _first = handle.channel_open_session().await.unwrap();
    assert!(handle.channel_open_session().await.is_err());
}
