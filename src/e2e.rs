//! Minimal standalone iMessage e2e client mirroring the bridge's startup:
//! saved APS state + restored GSA account (persist blob) + bridge anisette
//! identity, then connect, optionally send one message, listen briefly.

use std::io::Cursor;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use log::{error, info, warn};
use rustpush::{
    APSConnectionResource, APSState, AppleAccount, ConversationData, IDSNGMIdentity, IDSUser,
    IMClient, MADRID_SERVICE, LoginDelegate, Message, MessageInst, MessageType, NormalMessage,
    PersistAccountData, authenticate_apple, default_provider, login_apple_delegates, register,
    facetime::{FACETIME_SERVICE, VIDEO_SERVICE},
    findmy::MULTIPLEX_SERVICE,
    ids::user::IDSService,
    macos::MacOSConfig, OSConfig,
};
use keystore::init_keystore;
use keystore::software::{NoEncryptor, SoftwareKeystore};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone)]
struct SavedState {
    push: APSState,
    users: Vec<IDSUser>,
    identity: IDSNGMIdentity,
}

#[tokio::main(worker_threads = 1)]
async fn main() {
    pretty_env_logger::try_init().ok();

    // Same TLS crypto provider the bridge installs (aws-lc-rs).
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    init_keystore(SoftwareKeystore {
        state: plist::from_file("keystore.plist").unwrap_or_default(),
        update_state: Box::new(|state| {
            plist::to_file_xml("keystore.plist", state).unwrap();
        }),
        encryptor: NoEncryptor,
    });

    let config: Arc<MacOSConfig> = Arc::new(
        plist::from_file("hwconfig.plist").expect("hwconfig.plist missing — convert the hardware key first"),
    );

    let data = std::fs::read_to_string("config.plist").expect("config.plist missing — convert session.json first");
    let saved_state: SavedState =
        plist::from_reader_xml(Cursor::new(&data)).expect("config.plist is not a valid SavedState plist");
    info!("saved state loaded: {} users, identity present", saved_state.users.len());

    // ---- GSA account restore BEFORE connecting (bridge does login first) ----
    let client_info = config.get_gsa_config(&saved_state.push, false);
    let anisette = default_provider(client_info.clone(), std::path::PathBuf::from_str("anisette").unwrap());
    info!("anisette provider created (bridge state.plist)");

    let sess_text = std::fs::read_to_string("session.json").expect("session.json missing — copy the bridge session first");
    let sess: serde_json::Value = serde_json::from_str(&sess_text).unwrap();
    let blob_b64 = sess["account_persist_blob"].as_str().expect("no account_persist_blob in session.json");
    let blob_bytes = base64::engine::general_purpose::STANDARD.decode(blob_b64).expect("persist blob is not base64");
    let root: plist::Value = plist::from_bytes(&blob_bytes).expect("persist blob is not a plist");
    let account_val = root
        .as_dictionary()
        .and_then(|d| d.get("account"))
        .cloned()
        .expect("persist blob has no account record");
    let mut persisted: PersistAccountData = plist::from_value(&account_val).expect("account record does not deserialize");
    info!(
        "restored account record: username={}, adsid len={}, tokens={}",
        persisted.username,
        persisted.adsid.len(),
        persisted.tokens.len()
    );

    let persisted_username = persisted.username.clone();
    let persisted_hash = persisted.hashed_password.clone();
    let mut account = AppleAccount::new_with_anisette(
        client_info,
        anisette.clone(),
        Some(persisted),
        Box::new(|_| {}),
    )
    .expect("AppleAccount::new_with_anisette failed");
    info!("AppleAccount restored from persist blob");

    // Warm the GSA session: get_token validates/refreshes over HTTPS with
    // anisette headers, exactly like the bridge's startup login path.
    for key in ["com.apple.gs.idms.hb", "com.apple.gs.idms.pet"] {
        match account.get_token(key).await {
            Some(_) => info!("GSA warm-up: {key} available/refreshed"),
            None => warn!("GSA warm-up: {key} unavailable"),
        }
    }

    // Full startup auth parity with the bridge: fresh SRP login, then IDS +
    // MobileMe delegate authentication, exactly like login_start/finish.
    if std::env::var("RP_DELEGATE_AUTH").is_ok() {
        let username = persisted_username.clone();
        let hashed = persisted_hash.clone();
        match account.login_email_pass(&username, &hashed).await {
            Ok(icloud_state) => info!("login_email_pass result: {icloud_state:?}"),
            Err(e) => error!("login_email_pass failed: {e}"),
        }
        match login_apple_delegates(&account, None, config.as_ref(), &[LoginDelegate::IDS, LoginDelegate::MobileMe]).await {
            Ok(delegates) => {
                info!("delegates acquired: ids={}, mobileme={}", delegates.ids.is_some(), delegates.mobileme.is_some());
                if let Some(ids) = delegates.ids {
                    match authenticate_apple(ids, config.as_ref()).await {
                        Ok(user) => info!("authenticate_apple OK: user_id={}", user.user_id),
                        Err(e) => error!("authenticate_apple failed: {e}"),
                    }
                }
            }
            Err(e) => error!("login_apple_delegates failed: {e}"),
        }
    }

    let (connection, error) = APSConnectionResource::new(config.clone(), Some(saved_state.push.clone())).await;
    if let Some(err) = error {
        panic!("APS connection failed: {err}");
    }
    info!("APS connection resource created");

    // Log every frame Apple sends from this point on, so we can see what
    // precedes the socket close.
    {
        let mut frame_rx = connection.messages_cont.subscribe();
        tokio::spawn(async move {
            loop {
                match frame_rx.recv().await {
                    Ok(frame) => {
                        let s = format!("{frame:?}");
                        let s = s.get(0..300).unwrap_or(&s);
                        info!("FRAME IN: {s}");
                    }
                    Err(_) => break,
                }
            }
        });
    }

    // Give the connection a moment to settle before requesting topics
    // (the bridge logs in for several seconds between connect and client).
    tokio::time::sleep(Duration::from_secs(3)).await;

    // Diagnostic mode: keep the bare connection alive without IMClient/topics.
    if std::env::var("RP_NO_CLIENT").is_ok() {
        info!("RP_NO_CLIENT set: holding bare connection for 30s, no topics");
        tokio::time::sleep(Duration::from_secs(30)).await;
        info!("bare connection held to the end");
        return;
    }

    let mut users = saved_state.users.clone();
    let identity = saved_state.identity.clone();
    let services: &'static [&'static IDSService] = &[&MADRID_SERVICE, &MULTIPLEX_SERVICE, &FACETIME_SERVICE, &VIDEO_SERVICE];

    if users.is_empty() {
        panic!("no IDS users in saved state");
    }
    if users[0].registration.is_empty() {
        info!("registration empty — registering new identity...");
        register(config.as_ref(), &*connection.state.read().await, services, &mut users, &identity).await.unwrap();
    } else {
        info!("registration present — skipping register()");
    }

    let state = Arc::new(Mutex::new(Some(saved_state.clone())));
    let client = IMClient::new(
        connection.clone(),
        users,
        identity,
        services,
        "id_cache.plist".into(),
        config.clone(),
        Box::new(move |updated_keys| {
            let mut s = state.lock().unwrap();
            s.as_mut().unwrap().users = updated_keys;
        }),
    )
    .await;
    info!("IMClient created");

    let handles = client.identity.get_handles().await;
    if handles.is_empty() {
        panic!("no handles");
    }
    let handle = handles[0].clone();
    info!("handles: {handles:?}, using sender {handle}");

    // Keep the account alive for the run (bridge parity: token refresh, etc.).
    let _account = &mut account;

    // One-shot send when RP_SEND_TO is set.
    if let Ok(target) = std::env::var("RP_SEND_TO") {
        let text = std::env::var("RP_SEND_TEXT")
            .unwrap_or_else(|_| "e2e round-trip test from standalone rustpush client".to_string());
        info!("sending to {target}: {text}");
        let mut msg = NormalMessage::new(text, MessageType::IMessage);
        let mut inst = MessageInst::new(
            ConversationData {
                participants: vec![target.clone()],
                cv_name: None,
                sender_guid: None,
                after_guid: None,
            },
            &handle,
            Message::Message(msg),
        );
        match client.send(&mut inst).await {
            Ok(_job) => info!("SEND OK: msg_id={}", inst.id),
            Err(e) => error!("SEND FAILED: {e}"),
        }
    }

    // Listen for inbound messages and delivery confirmation for a bounded window.
    let listen_secs: u64 = std::env::var("RP_LISTEN_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(30);
    let mut subscription = connection.messages_cont.subscribe();
    info!("listening for {listen_secs}s...");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(listen_secs);
    let mut received = 0usize;
    loop {
        let timeout = deadline.saturating_duration_since(tokio::time::Instant::now());
        if timeout.is_zero() {
            info!("listen window over; received {received} messages");
            break;
        }
        tokio::select! {
            msg = subscription.recv() => {
                let Ok(msg) = msg else { break };
                match client.handle(msg).await {
                    Err(e) => { warn!("handle failed: {e}"); }
                    Ok(None) => {}
                    Ok(Some(m)) => {
                        received += 1;
                        if let Message::Error(e) = &m.message {
                            info!("APPLE ERROR: for_uuid={} status={} status_str={}", e.for_uuid, e.status, e.status_str);
                        }
                        if m.has_payload() {
                            println!("MESSAGE: {m}");
                        } else {
                            info!("non-payload message id={} has_context={}", m.id, m.certified_context.is_some());
                        }
                        if let Some(context) = m.certified_context {
                            info!("certifying delivery");
                            let _ = client.identity.certify_delivery("com.apple.madrid", &context, false).await;
                        }
                    }
                }
            }
        }
    }
}
