//! Thin JNI boundary over `bitaid-node` and `bitaid-tor` for the Android app (M4).
//!
//! Design invariants:
//! - Every `extern "system"` entry point is wrapped in `catch_unwind`; no panic crosses FFI.
//! - The Tor SOCKS secret (`BITAID_SOCKS`) never crosses JNI into Kotlin and is never logged:
//!   `startRole` injects `tor.listener.socks("main")` directly into `bitaid_node::config` in Rust.
//! - Fail-closed networking: `startRole` refuses to start unless `Tor` is running, and refuses any
//!   `BITAID_RPC` or `--peer` host that is not `.onion`.
//! - `SecretStore::get` distinguishes `Ok(None)` (absent) from `Err` (unreadable / decrypt failure).
//! - Single-threaded ordered event delivery: the role thread stores its exit code and calls
//!   `events::clear_sink()`, and the `bitaid-events` pump emits `RoleExited` only after draining
//!   every buffered `Event`.

use bitaid_node::commands::{self, Command};
use bitaid_node::events::{self, Event};
use bitaid_node::secrets::{self, SecretStore};
use bitaid_tor::Tor;
use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jdouble, jstring, JNI_FALSE, JNI_TRUE};
use jni::{JNIEnv, JavaVM};
use serde::Serialize;
use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};

static TOR: Mutex<Option<Arc<Tor>>> = Mutex::new(None);
static ROLE_RUNNING: AtomicBool = AtomicBool::new(false);

fn get_string(env: &mut JNIEnv, s: &JString) -> Option<String> {
    if s.is_null() {
        return None;
    }
    env.get_string(s).ok().map(Into::into)
}

fn to_jstring(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s)
        .map(JString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

fn clear_exc(env: &mut JNIEnv) -> bool {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
        true
    } else {
        false
    }
}

/// Checks that a URL (`http://user:pass@host:port/path`) or `host:port` targets a `.onion` host.
fn is_onion_target(raw: &str) -> bool {
    let after_scheme = raw.split("://").nth(1).unwrap_or(raw);
    let authority = after_scheme.split('/').next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = host_port.split(':').next().unwrap_or("");
    host.ends_with(".onion") && host.len() > ".onion".len()
}

/// Bridges `bitaid_node::secrets::SecretStore` to Kotlin's Tink/Keystore implementation.
struct JniSecretStore {
    vm: JavaVM,
    obj: GlobalRef,
}

impl SecretStore for JniSecretStore {
    fn get(&self, name: &str) -> std::io::Result<Option<Vec<u8>>> {
        let mut env = self
            .vm
            .attach_current_thread()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        env.with_local_frame(
            16,
            |env| -> jni::errors::Result<std::io::Result<Option<Vec<u8>>>> {
                let jname = env.new_string(name)?;
                let res = env.call_method(
                    &self.obj,
                    "get",
                    "(Ljava/lang/String;)[B",
                    &[JValue::Object(&jname)],
                );
                if clear_exc(env) {
                    return Ok(Err(std::io::Error::other(format!(
                        "SecretStore.get({name}) threw an exception"
                    ))));
                }
                let obj = res?.l()?;
                if obj.is_null() {
                    return Ok(Ok(None));
                }
                let arr = JByteArray::from(obj);
                Ok(Ok(Some(env.convert_byte_array(arr)?)))
            },
        )
        .map_err(|e| std::io::Error::other(e.to_string()))?
    }

    fn put(&self, name: &str, data: &[u8]) -> std::io::Result<()> {
        let mut env = self
            .vm
            .attach_current_thread()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let ok = env
            .with_local_frame(16, |env| -> jni::errors::Result<bool> {
                let jname = env.new_string(name)?;
                let jdata = env.byte_array_from_slice(data)?;
                let res = env.call_method(
                    &self.obj,
                    "put",
                    "(Ljava/lang/String;[B)Z",
                    &[JValue::Object(&jname), JValue::Object(&jdata)],
                );
                if clear_exc(env) {
                    return Ok(false);
                }
                res?.z()
            })
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        if ok {
            Ok(())
        } else {
            Err(std::io::Error::other("SecretStore.put failed"))
        }
    }

    fn append(&self, name: &str, line: &str) -> std::io::Result<()> {
        let mut env = self
            .vm
            .attach_current_thread()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let ok = env
            .with_local_frame(16, |env| -> jni::errors::Result<bool> {
                let jname = env.new_string(name)?;
                let jline = env.new_string(line)?;
                let res = env.call_method(
                    &self.obj,
                    "append",
                    "(Ljava/lang/String;Ljava/lang/String;)Z",
                    &[JValue::Object(&jname), JValue::Object(&jline)],
                );
                if clear_exc(env) {
                    return Ok(false);
                }
                res?.z()
            })
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        if ok {
            Ok(())
        } else {
            Err(std::io::Error::other("SecretStore.append failed"))
        }
    }
}

/// JSON wire shape delivered to Kotlin's `EventCallback.onEvent(String)`.
#[derive(Serialize)]
#[serde(tag = "type")]
enum WireEvent {
    Log {
        node: String,
        text: String,
    },
    Check {
        node: String,
        what: String,
        ok: bool,
        detail: String,
    },
    Summary {
        node: String,
        passed: u32,
        failed: u32,
    },
    Fatal {
        node: String,
        text: String,
    },
    Warning {
        node: String,
        text: String,
    },
    AlertIncoming {
        node: String,
        case: String,
    },
    Alert {
        node: String,
        case: String,
        cell: String,
        deposit: u64,
        reward: u64,
        bounty: u64,
        intervener_pct: u8,
        distance_m: Option<u32>,
        position_age_secs: Option<u64>,
        my_lat: Option<f64>,
        my_lon: Option<f64>,
        target_lat: Option<f64>,
        target_lon: Option<f64>,
        window_secs: u64,
    },
    AutoAccepted {
        node: String,
        case: String,
        cell: String,
        max_distance_m: u32,
        deposit: u64,
        reward: u64,
        bounty: u64,
        intervener_pct: u8,
    },
    Location {
        node: String,
        case: String,
        lat: f64,
        lon: f64,
    },
    BallotDue {
        node: String,
        case: String,
        seats: usize,
        my_seat: usize,
        remaining_blocks: u32,
        remaining_secs: u64,
    },
    BallotTick {
        node: String,
        case: String,
        remaining_blocks: u32,
        remaining_secs: u64,
    },
    BallotClosed {
        node: String,
        case: String,
    },
    AlertPassed {
        node: String,
        case: String,
        timed_out: bool,
    },
    ReadyToAlert {
        node: String,
    },
    CallerActive {
        node: String,
        case: String,
        responders: usize,
    },
    CallerUpdate {
        node: String,
        case: String,
        kind: String,
        body: String,
    },
    Listening {
        node: String,
        home: String,
        cells: usize,
    },
    ListeningCells {
        node: String,
        home: String,
        cells: usize,
    },
    SeatStatus {
        node: String,
        case: String,
        status: String,
        detail: String,
    },
    CoordMessage {
        node: String,
        case: String,
        sender: String,
        text: String,
    },
    SceneMessage {
        node: String,
        case: String,
        sender: String,
        kind: String,
        body: String,
    },
    UnitMemberAdded {
        node: String,
        case: String,
        seat: String,
        member_device_key: String,
        role: String,
    },
    CloserStandby {
        node: String,
        case: String,
        standby_pubkey: String,
        eta_band: u8,
        confirmed: bool,
    },
    CaseCancelled {
        node: String,
        case: String,
        at_height: u32,
        reason: String,
    },
    SeatOnScene {
        node: String,
        case: String,
        seat: String,
        on_scene_count: usize,
    },
    SceneResolved {
        node: String,
        case: String,
        at_height: u32,
    },
    AutoAcceptPolicy {
        node: String,
        enabled: bool,
        max_distance_m: u64,
    },
    EvidenceUploadStatus {
        node: String,
        case: String,
        chunks_uploaded: usize,
        chunks_pending: usize,
        segments_uploaded: usize,
        merkle_root: String,
    },
    BondNeedsFunding {
        node: String,
        address: String,
        sats: u64,
        fallback_height: u32,
        fallback_descriptor: String,
    },
    TwoFaSignRequired {
        node: String,
        case: String,
        kind: String,
        scheme: String,
        digest_hex: String,
        display_text: String,
        credential_id: Option<String>,
        rp_id: Option<String>,
        signer_request_json: Option<String>,
    },
    RoleExited {
        code: i32,
    },
}

impl From<Event> for WireEvent {
    fn from(e: Event) -> Self {
        match e {
            Event::Log { node, text } => WireEvent::Log { node, text },
            Event::Check {
                node,
                what,
                ok,
                detail,
            } => WireEvent::Check {
                node,
                what,
                ok,
                detail,
            },
            Event::Summary {
                node,
                passed,
                failed,
            } => WireEvent::Summary {
                node,
                passed,
                failed,
            },
            Event::Fatal { node, text } => WireEvent::Fatal { node, text },
            Event::Warning { node, text } => WireEvent::Warning { node, text },
            Event::AlertIncoming { node, case } => WireEvent::AlertIncoming { node, case },
            Event::Alert {
                node,
                case,
                cell,
                deposit,
                reward,
                bounty,
                intervener_pct,
                distance_m,
                position_age_secs,
                my_lat,
                my_lon,
                target_lat,
                target_lon,
                window_secs,
            } => WireEvent::Alert {
                node,
                case,
                cell,
                deposit,
                reward,
                bounty,
                intervener_pct,
                distance_m,
                position_age_secs,
                my_lat,
                my_lon,
                target_lat,
                target_lon,
                window_secs,
            },
            Event::AutoAccepted {
                node,
                case,
                cell,
                max_distance_m,
                deposit,
                reward,
                bounty,
                intervener_pct,
            } => WireEvent::AutoAccepted {
                node,
                case,
                cell,
                max_distance_m,
                deposit,
                reward,
                bounty,
                intervener_pct,
            },
            Event::Location {
                node,
                case,
                lat,
                lon,
            } => WireEvent::Location {
                node,
                case,
                lat,
                lon,
            },
            Event::BallotDue {
                node,
                case,
                seats,
                my_seat,
                remaining_blocks,
                remaining_secs,
            } => WireEvent::BallotDue {
                node,
                case,
                seats,
                my_seat,
                remaining_blocks,
                remaining_secs,
            },
            Event::BallotTick {
                node,
                case,
                remaining_blocks,
                remaining_secs,
            } => WireEvent::BallotTick {
                node,
                case,
                remaining_blocks,
                remaining_secs,
            },
            Event::BallotClosed { node, case } => WireEvent::BallotClosed { node, case },
            Event::AlertPassed {
                node,
                case,
                timed_out,
            } => WireEvent::AlertPassed {
                node,
                case,
                timed_out,
            },
            Event::ReadyToAlert { node } => WireEvent::ReadyToAlert { node },
            Event::CallerActive {
                node,
                case,
                responders,
            } => WireEvent::CallerActive {
                node,
                case,
                responders,
            },
            Event::CallerUpdate {
                node,
                case,
                kind,
                body,
            } => WireEvent::CallerUpdate {
                node,
                case,
                kind,
                body,
            },
            Event::Listening { node, home, cells } => WireEvent::Listening { node, home, cells },
            Event::ListeningCells { node, home, cells } => {
                WireEvent::ListeningCells { node, home, cells }
            }
            Event::SeatStatus {
                node,
                case,
                status,
                detail,
            } => WireEvent::SeatStatus {
                node,
                case,
                status,
                detail,
            },
            Event::CoordMessage {
                node,
                case,
                sender,
                text,
            } => WireEvent::CoordMessage {
                node,
                case,
                sender,
                text,
            },
            Event::SceneMessage {
                node,
                case,
                sender,
                kind,
                body,
            } => WireEvent::SceneMessage {
                node,
                case,
                sender,
                kind,
                body,
            },
            Event::UnitMemberAdded {
                node,
                case,
                seat,
                member_device_key,
                role,
            } => WireEvent::UnitMemberAdded {
                node,
                case,
                seat,
                member_device_key,
                role,
            },
            Event::CloserStandby {
                node,
                case,
                standby_pubkey,
                eta_band,
                confirmed,
            } => WireEvent::CloserStandby {
                node,
                case,
                standby_pubkey,
                eta_band,
                confirmed,
            },
            Event::CaseCancelled {
                node,
                case,
                at_height,
                reason,
            } => WireEvent::CaseCancelled {
                node,
                case,
                at_height,
                reason,
            },
            Event::SeatOnScene {
                node,
                case,
                seat,
                on_scene_count,
            } => WireEvent::SeatOnScene {
                node,
                case,
                seat,
                on_scene_count,
            },
            Event::SceneResolved {
                node,
                case,
                at_height,
            } => WireEvent::SceneResolved {
                node,
                case,
                at_height,
            },
            Event::AutoAcceptPolicy {
                node,
                enabled,
                max_distance_m,
            } => WireEvent::AutoAcceptPolicy {
                node,
                enabled,
                max_distance_m,
            },
            Event::EvidenceUploadStatus {
                node,
                case,
                chunks_uploaded,
                chunks_pending,
                segments_uploaded,
                merkle_root,
            } => WireEvent::EvidenceUploadStatus {
                node,
                case,
                chunks_uploaded,
                chunks_pending,
                segments_uploaded,
                merkle_root,
            },
            Event::BondNeedsFunding {
                node,
                address,
                sats,
                fallback_height,
                fallback_descriptor,
            } => WireEvent::BondNeedsFunding {
                node,
                address,
                sats,
                fallback_height,
                fallback_descriptor,
            },
            Event::TwoFaSignRequired {
                node,
                case,
                kind,
                scheme,
                digest_hex,
                display_text,
                credential_id,
                rp_id,
                signer_request_json,
            } => WireEvent::TwoFaSignRequired {
                node,
                case,
                kind,
                scheme,
                digest_hex,
                display_text,
                credential_id,
                rp_id,
                signer_request_json,
            },
            // an event this build does not know yet (Event is non_exhaustive): shown as a log line
            other => WireEvent::Log {
                node: String::new(),
                text: format!("{other:?}"),
            },
        }
    }
}

fn deliver_event(vm: &JavaVM, cb: &GlobalRef, ev: &WireEvent) {
    let Ok(json) = serde_json::to_string(ev) else {
        return;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return;
    };
    let _ = env.with_local_frame(16, |env| -> jni::errors::Result<()> {
        let jstr = env.new_string(&json)?;
        let _ = env.call_method(
            cb,
            "onEvent",
            "(Ljava/lang/String;)V",
            &[JValue::Object(&jstr)],
        );
        let _ = clear_exc(env);
        Ok(())
    });
}

struct RunningGuard;
impl Drop for RunningGuard {
    fn drop(&mut self) {
        events::clear_sink();
        ROLE_RUNNING.store(false, Ordering::Release);
    }
}

/// Installs Kotlin's Tink/Keystore `SecretStore`. Must be called before `startRole`.
#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_installSecretStore(
    env: JNIEnv,
    _class: JClass,
    store: JObject,
) -> jboolean {
    catch_unwind(AssertUnwindSafe(|| {
        if store.is_null() {
            return JNI_FALSE;
        }
        let Ok(vm) = env.get_java_vm() else {
            return JNI_FALSE;
        };
        let Ok(obj) = env.new_global_ref(store) else {
            return JNI_FALSE;
        };
        secrets::set_store(Arc::new(JniSecretStore { vm, obj }));
        JNI_TRUE
    }))
    .unwrap_or(JNI_FALSE)
}

/// Starts in-process Arti Tor. Returns `""` on success or an error message on failure.
/// The SOCKS secret is kept inside Rust and never returned to Kotlin.
#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_startTor(
    mut env: JNIEnv,
    _class: JClass,
    state_dir: JString,
    cache_dir: JString,
) -> jstring {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(state) = get_string(&mut env, &state_dir) else {
            return to_jstring(&mut env, "invalid state_dir");
        };
        let Some(cache) = get_string(&mut env, &cache_dir) else {
            return to_jstring(&mut env, "invalid cache_dir");
        };
        {
            let guard = TOR.lock().unwrap_or_else(|e| e.into_inner());
            if guard.is_some() {
                return to_jstring(&mut env, "");
            }
        }
        match Tor::start(&state, &cache) {
            Ok(tor) => {
                *TOR.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(tor));
                to_jstring(&mut env, "")
            }
            Err(e) => to_jstring(&mut env, &e),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_stopTor(_env: JNIEnv, _class: JClass) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let _old = TOR.lock().unwrap_or_else(|e| e.into_inner()).take();
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_setTorDormant(
    _env: JNIEnv,
    _class: JClass,
    soft: jboolean,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(tor) = TOR.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            tor.set_dormant(soft != JNI_FALSE);
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_torNetworkChanged(
    _env: JNIEnv,
    _class: JClass,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(tor) = TOR.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            tor.network_changed();
        }
    }));
}

/// Starts one `bitaid-node` role on a background thread.
/// Returns `""` on success, or a human-readable refusal reason on failure.
/// Fail-closed: refuses to start unless `Tor` is running and every `BITAID_RPC` and `--peer`
/// targets a `.onion` host.
#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_startRole(
    mut env: JNIEnv,
    _class: JClass,
    settings_json: JString,
    args_json: JString,
    listener: JObject,
) -> jstring {
    catch_unwind(AssertUnwindSafe(|| {
        if listener.is_null() {
            return to_jstring(&mut env, "missing event listener");
        }
        let Some(tor) = TOR.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            return to_jstring(&mut env, "Tor is not running");
        };
        let Some(s_json) = get_string(&mut env, &settings_json) else {
            return to_jstring(&mut env, "invalid settings JSON");
        };
        let Some(a_json) = get_string(&mut env, &args_json) else {
            return to_jstring(&mut env, "invalid args JSON");
        };
        let Ok(mut settings) = serde_json::from_str::<HashMap<String, String>>(&s_json) else {
            return to_jstring(&mut env, "malformed settings JSON");
        };
        let Ok(args) = serde_json::from_str::<Vec<String>>(&a_json) else {
            return to_jstring(&mut env, "malformed args JSON");
        };

        // Fail closed against clearnet leaks: RPC and every peer must be .onion.
        if let Some(rpc) = settings.get("BITAID_RPC") {
            if !rpc.is_empty() && !is_onion_target(rpc) {
                return to_jstring(&mut env, "RPC URL must be .onion");
            }
        }
        if let Some(cp) = settings.get("BITAID_CORE_PEER") {
            if !cp.is_empty() && !is_onion_target(cp) {
                return to_jstring(&mut env, "Core peer must be .onion");
            }
        }
        if let Some(ts) = settings.get("BITAID_TIP_SOURCES") {
            for item in ts.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                if let Some((_, addr)) = item.split_once('@') {
                    if !is_onion_target(addr.trim()) {
                        return to_jstring(&mut env, "tip source address must be .onion");
                    }
                }
            }
        }
        let mut iter = args.iter();
        while let Some(a) = iter.next() {
            if a == "--peer" {
                match iter.next() {
                    Some(p) if is_onion_target(p) => {}
                    _ => return to_jstring(&mut env, "peer address must be .onion"),
                }
            }
        }

        let Ok(vm_events) = env.get_java_vm() else {
            return to_jstring(&mut env, "JVM unavailable");
        };
        let Ok(cb_events) = env.new_global_ref(listener) else {
            return to_jstring(&mut env, "failed to retain listener");
        };
        if ROLE_RUNNING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return to_jstring(&mut env, "role still running");
        }

        // Inject the authenticated loopback SOCKS proxy directly in Rust so the secret never
        // crosses JNI or appears in Kotlin strings/logs.
        settings.insert("BITAID_SOCKS".into(), tor.listener.socks("main"));
        // and the node itself refuses every non-onion address, whatever it is given (the checks
        // above cover BITAID_RPC and --peer only)
        settings.insert("BITAID_ONION_ONLY".into(), "1".into());
        bitaid_node::config::set(settings);

        let (tx, rx) = std::sync::mpsc::channel::<Event>();
        events::set_sink(tx);

        let exit_code = Arc::new(AtomicI32::new(101));
        let exit_code_role = exit_code.clone();

        // Single event-delivering thread: drains every buffered event in order, then emits
        // RoleExited once the role thread calls events::clear_sink().
        let pump_res = std::thread::Builder::new()
            .name("bitaid-events".into())
            .spawn(move || {
                while let Ok(ev) = rx.recv() {
                    deliver_event(&vm_events, &cb_events, &WireEvent::from(ev));
                }
                let code = exit_code.load(Ordering::Acquire);
                deliver_event(&vm_events, &cb_events, &WireEvent::RoleExited { code });
            });
        if pump_res.is_err() {
            events::clear_sink();
            ROLE_RUNNING.store(false, Ordering::Release);
            return to_jstring(&mut env, "failed to start event thread");
        }

        let role_res = std::thread::Builder::new()
            .name("bitaid-role".into())
            .spawn(move || {
                let _guard = RunningGuard;
                let code = bitaid_node::roles::run(args);
                exit_code_role.store(code, Ordering::Release);
            });

        if role_res.is_err() {
            events::clear_sink();
            ROLE_RUNNING.store(false, Ordering::Release);
            return to_jstring(&mut env, "failed to start role thread");
        }
        to_jstring(&mut env, "")
    }))
    // never null: Kotlin reads the result as a non-null String
    .unwrap_or_else(|_| to_jstring(&mut env, "internal error starting the role"))
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_sendRaiseAlert(
    _env: JNIEnv,
    _class: JClass,
    has_loc: jboolean,
    lat: jdouble,
    lon: jdouble,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let at = if has_loc != JNI_FALSE {
            Some((lat, lon))
        } else {
            None
        };
        commands::send(Command::RaiseAlert { at });
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_setPayoutAddress(
    mut env: JNIEnv,
    _class: JClass,
    case_id: JString,
    address: JString,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let (Some(case), Some(addr)) = (
            get_string(&mut env, &case_id),
            get_string(&mut env, &address),
        ) {
            commands::set_payout_address(case, addr);
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_sendAccept(
    mut env: JNIEnv,
    _class: JClass,
    case_id: JString,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(case) = get_string(&mut env, &case_id) {
            commands::send(Command::Accept { case });
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_sendDecline(
    mut env: JNIEnv,
    _class: JClass,
    case_id: JString,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(case) = get_string(&mut env, &case_id) {
            commands::send(Command::Decline { case });
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_sendVote(
    mut env: JNIEnv,
    _class: JClass,
    case_id: JString,
    classes_json: JString,
    achieved: jboolean,
    misuse: jboolean,
) -> jboolean {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(case) = get_string(&mut env, &case_id) else {
            return JNI_FALSE;
        };
        let Some(cj) = get_string(&mut env, &classes_json) else {
            return JNI_FALSE;
        };
        let Ok(classes) = serde_json::from_str::<Vec<String>>(&cj) else {
            return JNI_FALSE;
        };
        if classes.is_empty() {
            return JNI_FALSE;
        }
        commands::send(Command::Vote {
            case,
            classes,
            achieved: achieved != JNI_FALSE,
            misuse: misuse != JNI_FALSE,
        });
        JNI_TRUE
    }))
    .unwrap_or(JNI_FALSE)
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_sendReleaseSeat(
    mut env: JNIEnv,
    _class: JClass,
    case_id: JString,
    reason: JString,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(case) = get_string(&mut env, &case_id) {
            let r = get_string(&mut env, &reason).unwrap_or_else(|| "released by responder".into());
            commands::send(Command::ReleaseSeat { case, reason: r });
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_sendCoordPost(
    mut env: JNIEnv,
    _class: JClass,
    case_id: JString,
    text: JString,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let (Some(case), Some(t)) = (get_string(&mut env, &case_id), get_string(&mut env, &text))
        {
            commands::send(Command::CoordPost { case, text: t });
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_sendSceneCall(
    mut env: JNIEnv,
    _class: JClass,
    case_id: JString,
    call: JString,
    detail: JString,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let (Some(case), Some(c)) = (get_string(&mut env, &case_id), get_string(&mut env, &call))
        {
            let d = get_string(&mut env, &detail).unwrap_or_default();
            commands::send(Command::SceneCall {
                case,
                call: c,
                detail: d,
            });
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_sendSceneStill(
    mut env: JNIEnv,
    _class: JClass,
    case_id: JString,
    camera: JString,
    sha256: JString,
    at_secs: jni::sys::jlong,
    jpeg_b64: JString,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let (Some(case), Some(cam), Some(sha), Some(b64)) = (
            get_string(&mut env, &case_id),
            get_string(&mut env, &camera),
            get_string(&mut env, &sha256),
            get_string(&mut env, &jpeg_b64),
        ) {
            commands::send(Command::SceneStill {
                case,
                camera: cam,
                sha256: sha,
                at_secs: at_secs.max(0) as u64,
                jpeg_b64: b64,
            });
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_sendSceneVoice(
    mut env: JNIEnv,
    _class: JClass,
    case_id: JString,
    secs: jni::sys::jint,
    sha256: JString,
    audio_b64: JString,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let (Some(case), Some(sha), Some(b64)) = (
            get_string(&mut env, &case_id),
            get_string(&mut env, &sha256),
            get_string(&mut env, &audio_b64),
        ) {
            commands::send(Command::SceneVoice {
                case,
                secs: secs.clamp(0, u16::MAX as i32) as u16,
                sha256: sha,
                audio_b64: b64,
            });
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_queueEvidenceSegment(
    mut env: JNIEnv,
    _class: JClass,
    case_id: JString,
    path: JString,
    camera: JString,
    sha256: JString,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let (Some(case), Some(p), Some(cam), Some(sha)) = (
            get_string(&mut env, &case_id),
            get_string(&mut env, &path),
            get_string(&mut env, &camera),
            get_string(&mut env, &sha256),
        ) {
            commands::send(Command::QueueEvidenceSegment {
                case,
                path: p,
                camera: cam,
                sha256: sha,
            });
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_sendAddUnitMember(
    mut env: JNIEnv,
    _class: JClass,
    case_id: JString,
    member_device_key: JString,
    role: JString,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let (Some(case), Some(mk)) = (
            get_string(&mut env, &case_id),
            get_string(&mut env, &member_device_key),
        ) {
            let r = get_string(&mut env, &role).unwrap_or_else(|| "standby".into());
            commands::send(Command::AddUnitMember {
                case,
                member_device_key: mk,
                role: r,
            });
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_sendCancelAlert(
    mut env: JNIEnv,
    _class: JClass,
    case_id: JString,
    reason: JString,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(case) = get_string(&mut env, &case_id) {
            let r = get_string(&mut env, &reason).unwrap_or_else(|| "caller safe".into());
            commands::send(Command::CancelAlert { case, reason: r });
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_setAutoAccept(
    _env: JNIEnv,
    _class: JClass,
    enabled: jboolean,
    max_distance_m: jni::sys::jlong,
    min_deposit: jni::sys::jlong,
    min_reward: jni::sys::jlong,
    min_bounty: jni::sys::jlong,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        commands::send(Command::SetAutoAccept {
            enabled: enabled != 0,
            max_distance_m: max_distance_m.max(0) as u64,
            min_deposit: min_deposit.max(0) as u64,
            min_reward: min_reward.max(0) as u64,
            min_bounty: min_bounty.max(0) as u64,
        });
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_sendClaimOnScene(
    mut env: JNIEnv,
    _class: JClass,
    case_id: JString,
    lat: jdouble,
    lon: jdouble,
    accuracy_m: jni::sys::jfloat,
    at_epoch_secs: jni::sys::jlong,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(case) = get_string(&mut env, &case_id) {
            commands::send(Command::ClaimOnScene {
                case,
                lat,
                lon,
                accuracy_m,
                at: at_epoch_secs.max(0) as u64,
            });
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_sendOffDuty(_env: JNIEnv, _class: JClass) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        commands::send(Command::OffDuty);
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_sendPosition(
    _env: JNIEnv,
    _class: JClass,
    lat: jdouble,
    lon: jdouble,
    accuracy_m: jni::sys::jfloat,
    at_epoch_secs: jni::sys::jlong,
    stationary_since_fix: jni::sys::jboolean,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if lat.is_finite() && lon.is_finite() && accuracy_m.is_finite() && at_epoch_secs >= 0 {
            commands::send(Command::Position {
                lat,
                lon,
                accuracy_m,
                at: at_epoch_secs as u64,
                stationary_since_fix: stationary_since_fix != 0,
            });
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_sendCallerUpdate(
    mut env: JNIEnv,
    _class: JClass,
    kind: JString,
    body: JString,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let (Some(k), Some(b)) = (get_string(&mut env, &kind), get_string(&mut env, &body)) {
            if !k.is_empty() && !b.is_empty() && b.len() <= 2048 {
                commands::send(Command::CallerUpdate { kind: k, body: b });
            }
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_sendTwoFaSignature(
    mut env: JNIEnv,
    _class: JClass,
    case_id: JString,
    kind: JString,
    sig_hex: JString,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let (Some(case), Some(k), Some(sig)) = (
            get_string(&mut env, &case_id),
            get_string(&mut env, &kind),
            get_string(&mut env, &sig_hex),
        ) {
            commands::send(Command::TwoFaSignature {
                case,
                kind: k,
                sig_hex: sig,
            });
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_enrolTwoFa(
    mut env: JNIEnv,
    _class: JClass,
    scheme: JString,
    twofa_pubkey: JString,
    credential_id: JString,
    rp_id: JString,
    derivation_path: JString,
    proof: JString,
    cold_key: JString,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let (Some(pk), Some(pr)) = (
            get_string(&mut env, &twofa_pubkey),
            get_string(&mut env, &proof),
        ) {
            let sc = get_string(&mut env, &scheme)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "bip340".into());
            let cid = get_string(&mut env, &credential_id)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let rp = get_string(&mut env, &rp_id)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let dp = get_string(&mut env, &derivation_path)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let ck = get_string(&mut env, &cold_key)
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty());
            commands::send(Command::EnrolTwoFa {
                scheme: sc,
                twofa_pubkey: pk.trim().to_string(),
                credential_id: cid,
                rp_id: rp,
                derivation_path: dp,
                proof: pr.trim().to_string(),
                cold_key: ck,
            });
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_removeTwoFa(
    mut env: JNIEnv,
    _class: JClass,
    new_scheme: JString,
    new_twofa_pubkey: JString,
    new_credential_id: JString,
    new_rp_id: JString,
    new_derivation_path: JString,
    enrol_height: jni::sys::jint,
    auth: JString,
    new_proof: JString,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(a) = get_string(&mut env, &auth) {
            let opt_str =
                |s: Option<String>| s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
            commands::send(Command::RemoveTwoFa {
                new_scheme: opt_str(get_string(&mut env, &new_scheme))
                    .map(|v| v.to_ascii_lowercase()),
                new_twofa_pubkey: opt_str(get_string(&mut env, &new_twofa_pubkey)),
                new_credential_id: opt_str(get_string(&mut env, &new_credential_id)),
                new_rp_id: opt_str(get_string(&mut env, &new_rp_id)),
                new_derivation_path: opt_str(get_string(&mut env, &new_derivation_path)),
                enrol_height: enrol_height.max(0) as u32,
                auth: a.trim().to_string(),
                new_proof: opt_str(get_string(&mut env, &new_proof)),
            });
        }
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_twoFaEnrolDigest(
    mut env: JNIEnv,
    _class: JClass,
    scheme: JString,
    identity_hex: JString,
    twofa_pubkey_hex: JString,
    credential_id: JString,
    rp_id: JString,
    derivation_path: JString,
    cold_key_hex: JString,
) -> jni::sys::jstring {
    let out = catch_unwind(AssertUnwindSafe(|| {
        bitaid_node::twofa::enrol_digest_hex_wire(
            &get_string(&mut env, &scheme).unwrap_or_default(),
            &get_string(&mut env, &identity_hex).unwrap_or_default(),
            &get_string(&mut env, &twofa_pubkey_hex).unwrap_or_default(),
            &get_string(&mut env, &credential_id).unwrap_or_default(),
            &get_string(&mut env, &rp_id).unwrap_or_default(),
            &get_string(&mut env, &derivation_path).unwrap_or_default(),
            &get_string(&mut env, &cold_key_hex).unwrap_or_default(),
        )
    }))
    .unwrap_or_default();
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_twoFaRemoveDigest(
    mut env: JNIEnv,
    _class: JClass,
    identity_hex: JString,
    current_scheme: JString,
    current_twofa_hex: JString,
    current_credential_id: JString,
    current_rp_id: JString,
    current_derivation_path: JString,
    new_scheme: JString,
    new_twofa_hex: JString,
    new_credential_id: JString,
    new_rp_id: JString,
    new_derivation_path: JString,
    enrol_height: jni::sys::jint,
) -> jni::sys::jstring {
    let out = catch_unwind(AssertUnwindSafe(|| {
        bitaid_node::twofa::remove_digest_hex_wire(
            &get_string(&mut env, &identity_hex).unwrap_or_default(),
            &get_string(&mut env, &current_scheme).unwrap_or_default(),
            &get_string(&mut env, &current_twofa_hex).unwrap_or_default(),
            &get_string(&mut env, &current_credential_id).unwrap_or_default(),
            &get_string(&mut env, &current_rp_id).unwrap_or_default(),
            &get_string(&mut env, &current_derivation_path).unwrap_or_default(),
            &get_string(&mut env, &new_scheme).unwrap_or_default(),
            &get_string(&mut env, &new_twofa_hex).unwrap_or_default(),
            &get_string(&mut env, &new_credential_id).unwrap_or_default(),
            &get_string(&mut env, &new_rp_id).unwrap_or_default(),
            &get_string(&mut env, &new_derivation_path).unwrap_or_default(),
            enrol_height.max(0) as u32,
        )
    }))
    .unwrap_or_default();
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_btcEnrolText(
    mut env: JNIEnv,
    _class: JClass,
    identity_hex: JString,
    twofa_pubkey_hex: JString,
    derivation_path: JString,
    cold_key_hex: JString,
) -> jstring {
    let out = catch_unwind(AssertUnwindSafe(|| {
        bitaid_node::twofa::btc_enrol_text_wire(
            &get_string(&mut env, &identity_hex).unwrap_or_default(),
            &get_string(&mut env, &twofa_pubkey_hex).unwrap_or_default(),
            &get_string(&mut env, &derivation_path).unwrap_or_default(),
            &get_string(&mut env, &cold_key_hex).unwrap_or_default(),
        )
    }))
    .unwrap_or_default();
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_btcRemoveText(
    mut env: JNIEnv,
    _class: JClass,
    identity_hex: JString,
    current_twofa_hex: JString,
    derivation_path: JString,
    new_scheme: JString,
    new_twofa_hex: JString,
    enrol_height: jni::sys::jint,
) -> jstring {
    let out = catch_unwind(AssertUnwindSafe(|| {
        bitaid_node::twofa::btc_remove_text_wire(
            &get_string(&mut env, &identity_hex).unwrap_or_default(),
            &get_string(&mut env, &current_twofa_hex).unwrap_or_default(),
            &get_string(&mut env, &derivation_path).unwrap_or_default(),
            &get_string(&mut env, &new_scheme).unwrap_or_default(),
            &get_string(&mut env, &new_twofa_hex).unwrap_or_default(),
            enrol_height.max(0) as u32,
        )
    }))
    .unwrap_or_default();
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_signerGenerateKey(
    mut env: JNIEnv,
    _class: JClass,
    secret_hex_or_empty: JString,
) -> jstring {
    let out = catch_unwind(AssertUnwindSafe(|| {
        bitaid_node::twofa_signer::generate_or_derive_key_json(
            &get_string(&mut env, &secret_hex_or_empty).unwrap_or_default(),
        )
    }))
    .unwrap_or_else(|_| r#"{"ok":false,"error":"panic"}"#.into());
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_signerVerifyRequestJson(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
) -> jstring {
    let out = catch_unwind(AssertUnwindSafe(|| {
        bitaid_node::twofa_signer::verify_request_json(
            &get_string(&mut env, &request_json).unwrap_or_default(),
        )
    }))
    .unwrap_or_else(|_| r#"{"ok":false,"error":"panic"}"#.into());
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_signerSignRequest(
    mut env: JNIEnv,
    _class: JClass,
    secret_hex: JString,
    request_json: JString,
) -> jstring {
    let out = catch_unwind(AssertUnwindSafe(|| {
        bitaid_node::twofa_signer::sign_request_json(
            &get_string(&mut env, &secret_hex).unwrap_or_default(),
            &get_string(&mut env, &request_json).unwrap_or_default(),
        )
    }))
    .unwrap_or_else(|_| r#"{"ok":false,"error":"panic"}"#.into());
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_signerEncodeRequestQr(
    mut env: JNIEnv,
    _class: JClass,
    request_json: JString,
    max_chunk_chars: jni::sys::jint,
) -> jstring {
    let out = catch_unwind(AssertUnwindSafe(|| {
        let req = get_string(&mut env, &request_json).unwrap_or_default();
        let chunk = if max_chunk_chars > 0 {
            max_chunk_chars as usize
        } else {
            bitaid_node::twofa_signer::DEFAULT_QR_CHUNK_CHARS
        };
        bitaid_node::twofa_signer::encode_request_qr_json(&req, chunk)
    }))
    .unwrap_or_else(|_| "[]".into());
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_signerDecodeRequestQrFrames(
    mut env: JNIEnv,
    _class: JClass,
    frames_json: JString,
) -> jstring {
    let out = catch_unwind(AssertUnwindSafe(|| {
        bitaid_node::twofa_signer::decode_request_qr_json(
            &get_string(&mut env, &frames_json).unwrap_or_default(),
        )
    }))
    .unwrap_or_else(|_| r#"{"ok":false,"error":"panic"}"#.into());
    to_jstring(&mut env, &out)
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_signerDecodeResponseQr(
    mut env: JNIEnv,
    _class: JClass,
    frames_json: JString,
) -> jstring {
    let out = catch_unwind(AssertUnwindSafe(|| {
        bitaid_node::twofa_signer::decode_response_qr_json(
            &get_string(&mut env, &frames_json).unwrap_or_default(),
        )
    }))
    .unwrap_or_else(|_| r#"{"ok":false,"error":"panic"}"#.into());
    to_jstring(&mut env, &out)
}

/// Fetches display-only BTC/fiat prices over in-process Arti Tor using fresh one-shot
/// isolation circuits (`q-price-m` for mempool.space `.onion`, `q-price-k` for Kraken over Tor).
/// Returns JSON `FiatQuoteResult`. The SOCKS secret never crosses JNI.
#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_fetchFiatPrices(
    mut env: JNIEnv,
    _class: JClass,
    currency: JString,
) -> jstring {
    catch_unwind(AssertUnwindSafe(|| {
        let cur = get_string(&mut env, &currency).unwrap_or_else(|| "USD".into());
        let Some(tor) = TOR.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            return to_jstring(&mut env, r#"{"error":"tor_not_running"}"#);
        };
        let socks_m = tor.listener.socks("q-price-m");
        let socks_k = tor.listener.socks("q-price-k");
        let quote = bitaid_node::fiat::fetch_via_socks(&cur, &socks_m, &socks_k);
        let json = serde_json::to_string(&quote)
            .unwrap_or_else(|_| r#"{"error":"serialize_failed"}"#.into());
        to_jstring(&mut env, &json)
    }))
    .unwrap_or_else(|_| to_jstring(&mut env, r#"{"error":"panic"}"#))
}

/// Returns JSON H3 cell polygons matching `bitaid_node::roles::reach_cells(lat, lon, reach_m)`.
#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_reachCellPolygons(
    mut env: JNIEnv,
    _class: JClass,
    lat: jdouble,
    lon: jdouble,
    reach_m: jni::sys::jlong,
) -> jstring {
    catch_unwind(AssertUnwindSafe(|| {
        let rm = reach_m.max(0) as u64;
        let json = bitaid_node::roles::reach_cell_polygons_json(lat, lon, rm);
        to_jstring(&mut env, &json)
    }))
    .unwrap_or_else(|_| to_jstring(&mut env, r#"{"resolution":0,"cells":[]}"#))
}

/// Derives the 64-hex x-only identity pubkey from a 64-hex secret key (never logs the secret).
#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_derivePubkeyHex(
    mut env: JNIEnv,
    _class: JClass,
    secret_hex: JString,
) -> jstring {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(sec) = get_string(&mut env, &secret_hex) else {
            return to_jstring(&mut env, "");
        };
        let pub_hex = bitaid_node::roles::derive_xonly_pubkey_hex(&sec).unwrap_or_default();
        to_jstring(&mut env, &pub_hex)
    }))
    .unwrap_or_else(|_| to_jstring(&mut env, ""))
}

/// Automatically registers this phone's identity key with the home Core using the one-time
/// pairing token from `app_light_qr.png`, over in-process Arti Tor (`q-pair` circuit).
/// Returns `""` on success (`"paired"`), `"tor_not_running"` if Tor isn't started yet, or an error.
#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_pairWithCore(
    mut env: JNIEnv,
    _class: JClass,
    peer_onion: JString,
    core_pubkey: JString,
    phone_secret_hex: JString,
    pair_token_hex: JString,
) -> jstring {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(peer) = get_string(&mut env, &peer_onion) else {
            return to_jstring(&mut env, "invalid peer");
        };
        let Some(core_pk) = get_string(&mut env, &core_pubkey) else {
            return to_jstring(&mut env, "invalid core pubkey");
        };
        let Some(sec) = get_string(&mut env, &phone_secret_hex) else {
            return to_jstring(&mut env, "invalid phone secret");
        };
        let Some(tok) = get_string(&mut env, &pair_token_hex) else {
            return to_jstring(&mut env, "invalid pair token");
        };
        let Some(tor) = TOR.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            return to_jstring(&mut env, "tor_not_running");
        };
        let socks = tor.listener.socks("q-pair");
        match bitaid_node::light_client::pair_with_core(&peer, &core_pk, &sec, &tok, Some(&socks)) {
            Ok(_) => to_jstring(&mut env, ""),
            Err(e) => to_jstring(&mut env, &e),
        }
    }))
    .unwrap_or_else(|_| to_jstring(&mut env, "internal error pairing with core"))
}

/// Downloads a regional offline Mapsforge `.map` file over in-process Arti Tor (`q-map` circuit),
/// verifies its Mapsforge header and SHA-256, and reports progress to `cb.onProgress(done, total)`.
/// Returns `""` on success or an error message on failure (deleting any corrupted file).
#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_downloadOfflineMap(
    mut env: JNIEnv,
    _class: JClass,
    url: JString,
    dest_path: JString,
    expected_sha256: JString,
    cb: JObject,
) -> jstring {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(u) = get_string(&mut env, &url) else {
            return to_jstring(&mut env, "invalid URL");
        };
        let Some(dest) = get_string(&mut env, &dest_path) else {
            return to_jstring(&mut env, "invalid dest_path");
        };
        let sha = get_string(&mut env, &expected_sha256).unwrap_or_default();
        let Some(tor) = TOR.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            return to_jstring(&mut env, "tor_not_running");
        };
        let socks = tor.listener.socks("q-map");
        let res = bitaid_node::maps::download_and_verify_via_socks(
            &u,
            std::path::Path::new(&dest),
            &sha,
            &socks,
            |done, total| {
                if !cb.is_null() {
                    let _ = env.call_method(
                        &cb,
                        "onProgress",
                        "(JJ)V",
                        &[JValue::Long(done as i64), JValue::Long(total as i64)],
                    );
                    let _ = clear_exc(&mut env);
                }
            },
        );
        match res {
            Ok(_) => to_jstring(&mut env, ""),
            Err(e) => to_jstring(&mut env, &e),
        }
    }))
    .unwrap_or_else(|_| to_jstring(&mut env, "internal error downloading map"))
}

static CORE_APP: Mutex<Option<bitaid_node::core_app::CoreAppHandle>> = Mutex::new(None);

/// Starts the embedded Bitaid Core app daemon (local dashboard + optional stateless Tier-2
/// listener) for a recycled Android phone (`design/core_app.md`).
/// Returns JSON `{"dashboard_url","core_pubkey","lan_code"}` or `{"error": "..."}`.
#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_startCoreApp(
    mut env: JNIEnv,
    _class: JClass,
    config_json: JString,
) -> jstring {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw) = get_string(&mut env, &config_json) else {
            return to_jstring(&mut env, r#"{"error":"invalid config JSON"}"#);
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else {
            return to_jstring(&mut env, r#"{"error":"malformed config JSON"}"#);
        };
        let data_dir = v["data_dir"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("./bitaid-core"));
        let lan = v["lan"].as_bool().unwrap_or(false);
        let http_bind = v["http_bind"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(String::from)
            .unwrap_or_else(|| {
                if lan {
                    "0.0.0.0:7490".into()
                } else {
                    "127.0.0.1:7490".into()
                }
            });
        let lan_code =
            if lan || (!http_bind.starts_with("127.0.0.1:") && !http_bind.starts_with("[::1]:")) {
                Some(
                    v["lan_code"]
                        .as_str()
                        .filter(|s| !s.trim().is_empty())
                        .map(String::from)
                        .unwrap_or_else(bitaid_node::core_app::generate_lan_code),
                )
            } else {
                None
            };
        let cfg = bitaid_node::core_app::CoreAppConfig {
            data_dir,
            http_bind,
            lan_code,
            rpc_url: v["rpc_url"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(String::from),
            wallet: v["wallet"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("w")
                .to_string(),
            onion_peer: v["onion_peer"].as_str().unwrap_or("").to_string(),
            tip_sources: v["tip_sources"].as_str().unwrap_or("").to_string(),
            tier2_bind: v["tier2_bind"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(String::from),
            pinned_pool_key: v["pinned_pool_key"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(String::from),
            include_test_wallet_in_pairing: v["include_test_wallet"].as_bool().unwrap_or(false),
            profile: bitaid_node::core_app::DeviceProfile::RecycledPhone,
        };

        let mut slot = CORE_APP.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = slot.take() {
            prev.stop();
        }
        match bitaid_node::core_app::spawn_background(cfg) {
            Ok(handle) => {
                let resp = serde_json::json!({
                    "dashboard_url": handle.dashboard_url,
                    "core_pubkey": handle.core_pubkey,
                    "lan_code": handle.lan_code,
                })
                .to_string();
                *slot = Some(handle);
                to_jstring(&mut env, &resp)
            }
            Err(e) => {
                let resp = serde_json::json!({ "error": e }).to_string();
                to_jstring(&mut env, &resp)
            }
        }
    }))
    .unwrap_or_else(|_| to_jstring(&mut env, r#"{"error":"internal error starting Core app"}"#))
}

#[no_mangle]
pub extern "system" fn Java_com_bitaid_app_NativeBridge_stopCoreApp(_env: JNIEnv, _class: JClass) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Some(handle) = CORE_APP.lock().unwrap_or_else(|e| e.into_inner()).take() {
            handle.stop();
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::is_onion_target;

    #[test]
    fn onion_target_check() {
        assert!(is_onion_target(
            "http://user:pass@abc123.onion:38332/wallet/w"
        ));
        assert!(is_onion_target("abc123.onion:7470"));
        assert!(!is_onion_target("http://user:pass@127.0.0.1:38332"));
        assert!(!is_onion_target("example.com:7470"));
        assert!(!is_onion_target(".onion:7470"));
    }
}
