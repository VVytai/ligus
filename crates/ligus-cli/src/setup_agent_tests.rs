//! The one-step agent end to end (workspace model v3, 17.4 and H4): on a
//! real workspace (rules 4, as new ones are) on the in-process test relay,
//! Alex's desk adds @coder on a model gateway his laptop offers, placed on
//! the laptop, in one run of `ligus setup agent`. It writes one agent
//! record carrying its own run spec (the gateway and model) and its host,
//! with no workspace runtime first, asks for the passkey once, and the
//! laptop's own fold accepts it. A second agent is the same: one event, one
//! passkey.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use ligus_core::agent_run::Placement;
use ligus_core::{workspace_config_session_id, HostKind, HostModelGateway, HostOffer, OfferKind, SessionEvent, WorkspaceHost};
use ligus_runtime::chat_service::{PresenceProvider, PresenceRequest};
use ligus_runtime::setup::{self, FlowId, Inputs, RunOpts, Secrets};

use crate::approvals_cmd_tests::world;
use crate::handoff_tests::linked_laptop;
use crate::setup_cmd::CliOps;
use crate::{open_service, sync_once};

/// The test recovery key as Alex's passkey, counting the ceremonies.
struct Counting(ligus_core::presence::RecoveryKey, Arc<AtomicUsize>);

impl PresenceProvider for Counting {
    fn assert(&self, req: &PresenceRequest) -> Result<ligus_core::presence::PresenceAssertion, String> {
        self.1.fetch_add(1, Ordering::SeqCst);
        Ok(self.0.assert(&req.challenge))
    }
}

fn config_events(cfg: &crate::Config, ws: uuid::Uuid) -> Vec<SessionEvent> {
    open_service(cfg).unwrap().store().list(workspace_config_session_id(ws)).unwrap().into_iter().map(|e| e.payload).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn coder_on_a_gateway_model_placed_on_a_host_in_one_step() {
    let w = world().await;
    let lap = linked_laptop(&w).await;
    let ws = w.ws;

    // The laptop lists a gateway (its own record, signed by its own device).
    let lap_id = {
        let mut svc = open_service(&lap).unwrap();
        let id = svc.device_id().to_string();
        let mut h = WorkspaceHost::new(id.clone(), HostKind::Device, "laptop");
        h.model_gateways = vec![HostModelGateway { name: "gw-home".into(), api: "openai".into() }];
        h.offers = Some(vec![HostOffer { name: "gw-home".into(), kind: OfferKind::Gateway, harness: String::new(), wire: "openai".into() }]);
        svc.register_host(ws, h).unwrap();
        id
    };
    sync_once(&lap).await.unwrap();
    sync_once(&w.desk).await.unwrap();

    let acct = open_service(&w.desk).unwrap().author().account_id.unwrap();
    let ceremonies = Arc::new(AtomicUsize::new(0));
    let run = |name: &str, ceremonies: &Arc<AtomicUsize>| {
        let mut ops = CliOps::open(&w.desk).unwrap();
        ops.set_presence(Arc::new(Counting(ligus_core::testkit::test_recovery_key(acct), ceremonies.clone())));
        let i = Inputs::new().with("name", name).with("source", "gateway:gw-home").with("model", "auto");
        // The form says where it runs and what it takes before anything runs.
        let form = setup::form(FlowId::Agent, &ops, &i);
        let runs_on = form.fields().find(|f| f.id == "runs-on").unwrap();
        assert_eq!(runs_on.default.as_deref(), Some(lap_id.as_str()), "the only host that offers it");
        assert_eq!(runs_on.note.as_deref(), Some(format!("Turns run on laptop. When it's offline, @{name} waits.").as_str()));
        let expected = form.confirmations;
        let out = setup::run(FlowId::Agent, &mut ops, &i, &Secrets::new(), &RunOpts::default());
        assert_eq!(out.exit, 0, "{}", out.to_json(false));
        expected
    };

    let before = config_events(&w.desk, ws).len();
    assert_eq!(run("coder", &ceremonies), 1, "the form said one passkey");
    let new: Vec<SessionEvent> = config_events(&w.desk, ws).split_off(before);
    assert_eq!(new.len(), 1, "one agent record, no workspace runtime first: {new:?}");
    let SessionEvent::AgentUpserted { agent } = &new[0] else { panic!("{:?}", new[0]) };
    let run_spec = agent.run.as_ref().expect("the agent carries its run spec");
    assert_eq!((run_spec.source.as_str(), run_spec.model.as_str()), ("gw-home", "auto"));
    assert_eq!((agent.name.as_str(), agent.host_id.as_str()), ("coder", lap_id.as_str()));
    assert!(agent.runtime_id.starts_with("run:"), "{}", agent.runtime_id);
    assert_eq!(agent.placement, Some(Placement::Host { host_id: lap_id.clone() }));
    assert_eq!(ceremonies.load(Ordering::SeqCst), 1, "one passkey confirmation");

    // The laptop's own fold accepts it.
    sync_once(&w.desk).await.unwrap();
    sync_once(&lap).await.unwrap();
    let svc = open_service(&lap).unwrap();
    let cfg = svc.workspace_config(ws).unwrap().unwrap();
    let a = cfg.agents().iter().find(|a| a.name == "coder").expect("@coder on the laptop's fold");
    assert_eq!(a.host_id, lap_id);
    assert_eq!(a.run.as_ref().map(|r| r.source.as_str()), Some("gw-home"));

    // A second agent on the same model: one event, one passkey too.
    let c2 = Arc::new(AtomicUsize::new(0));
    let before = config_events(&w.desk, ws).len();
    assert_eq!(run("reviewer", &c2), 1);
    let new = config_events(&w.desk, ws).split_off(before);
    assert!(matches!(new.as_slice(), [SessionEvent::AgentUpserted { .. }]), "{new:?}");
    assert_eq!(c2.load(Ordering::SeqCst), 1);
}
