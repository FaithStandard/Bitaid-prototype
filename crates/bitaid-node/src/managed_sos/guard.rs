//! Experimental one-shot signer guards, local to one oracle. Only a
//! reconciled replay may call these. Never erase a decision during a reorg.
use super::*;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;

pub(super) struct Guard {
    dir: PathBuf,
    op: OutPoint,
}

impl Guard {
    pub(super) fn fixture(op: OutPoint) -> Self {
        let dir = std::env::temp_dir().join(format!("managed-sos-{:032x}", rand::random::<u128>()));
        std::fs::create_dir(&dir).unwrap();
        Self { dir, op }
    }

    fn path(&self, phase: &str) -> PathBuf {
        self.dir.join(format!("{}-{}-{phase}", self.op.txid, self.op.vout))
    }

    // Create exclusively. A torn write or a disagreeing writer blocks progress.
    // Even an identical retry must sync before returning to the signer.
    fn persist(&self, phase: &str, action: &str, id: Id) -> io::Result<()> {
        let path = self.path(phase);
        let record = format!("v1|{}|{phase}|{action}|{}\n", self.op, hex::encode(id));
        let f = match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                file.write_all(record.as_bytes())?;
                file
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if std::fs::read(&path)? != record.as_bytes() {
                    return Err(io::Error::other("conflicting or incomplete signer record"));
                }
                OpenOptions::new().write(true).open(&path)?
            }
            Err(e) => return Err(e),
        };
        f.sync_all()?;
        File::open(&self.dir)?.sync_all()
    }

    pub(super) fn reserve(&self, state: State) -> bool {
        matches!(state, State::Held(id) if self.persist("entry", "reserve", id).is_ok())
    }

    // Requires an existing enrollment. Never recreate a missing entry at exit.
    pub(super) fn finish(&self, grant: Id, action: &str, id: Id) -> bool {
        let expected = format!("v1|{}|entry|reserve|{}\n", self.op, hex::encode(grant));
        if std::fs::read(self.path("entry")).ok().as_deref() != Some(expected.as_bytes()) {
            return false;
        }
        self.persist("decision", action, id).is_ok()
    }

    pub(super) fn cleanup(self) {
        for phase in ["entry", "decision"] {
            let path = self.path(phase);
            if path.exists() { std::fs::remove_file(path).unwrap(); }
        }
        std::fs::remove_dir(self.dir).unwrap();
    }
}

#[test]
fn signer_restarts_and_conflicting_replay() {
    let (g, consent, v) = enroll(true);
    let snap = clean(&v);
    let guard = Guard::fixture(snap.op);
    let events = [(99, Event::Reserve(&g, &consent))];
    assert!(!guard.finish(g.id(), "release", [1; 32]));
    assert!(guard.reserve(snap.replay(&v, &events)));
    let restart = Guard { dir: guard.dir.clone(), op: snap.op };
    assert!(restart.reserve(snap.replay(&v, &events)));
    assert!(restart.persist("entry", "withdraw", [1; 32]).is_err());
    assert!(!restart.reserve(State::Held([0; 32])));
    let p = press(&g);
    let proof = sign(&key(7), p.id());
    let activated = snap.replay(&v, &[events[0], (101, Event::Activate(&p, &proof))]);
    let State::Activated(id) = activated else { panic!("no activation") };
    assert!(restart.finish(g.id(), "activate", id));
    // Another branch omits the press and would otherwise release the deposit.
    let mut later = v.clone();
    later.height = g.end + 3;
    assert!(snap.release(&g, &later, &events));
    assert!(!guard.finish(g.id(), "release", [1; 32]));
    assert!(guard.finish(g.id(), "activate", id));
    std::fs::write(guard.path("decision"), b"v1|").unwrap();
    assert!(!restart.finish(g.id(), "activate", id));
    assert!(!restart.finish(g.id(), "release", [1; 32]));
    guard.cleanup();
}

#[test]
fn enrollment_and_idle_withdrawal_cannot_both_win() {
    let (g, sig, v) = enroll(true);
    let snap = clean(&v);
    let guard = Guard::fixture(snap.op);
    let state = snap.replay(&v, &[(99, Event::Reserve(&g, &sig))]);
    let start = std::sync::Barrier::new(2);
    let (held, withdrawn) = std::thread::scope(|s| {
        let a = s.spawn(|| { start.wait(); guard.reserve(state) });
        let b = s.spawn(|| { start.wait(); guard.persist("entry", "withdraw", [1; 32]).is_ok() });
        (a.join().unwrap(), b.join().unwrap())
    });
    assert_ne!(held, withdrawn);
    assert_eq!(guard.reserve(State::Held(g.id())), held);
    assert_eq!(guard.persist("entry", "withdraw", [1; 32]).is_ok(), withdrawn);
    guard.cleanup();
}
