use secrets_api::DeviceDto;
use secrets_core::fingerprint::Fingerprint;
use secrets_core::id::{Device, Env, Id, User};
use secrets_core::log::{Access, ProjectState};

/// A machine with access to a project. Everything but the name is from the signed log.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Machine {
    pub device: Id<Device>,
    /// From the server.
    pub name: String,
    pub fpr: Fingerprint,
    pub grants: Vec<(Id<Env>, Access)>,
    /// The owners who approved it.
    pub by: Vec<Id<User>>,
}

impl Machine {
    pub fn approved_by(&self, user: &Id<User>) -> bool {
        self.by.contains(user)
    }
}

pub fn machines(state: &ProjectState, named: &[DeviceDto]) -> Vec<Machine> {
    let mut out: Vec<Machine> = Vec::new();
    for g in state.grants() {
        match out.iter_mut().find(|m| m.device == g.device) {
            Some(m) => {
                m.grants.push((g.env, g.access));
                if !m.by.contains(&g.by) {
                    m.by.push(g.by);
                }
            }
            None => out.push(Machine {
                device: g.device,
                name: named
                    .iter()
                    .find(|d| d.device_id == g.device)
                    .map_or_else(|| g.device.to_string(), |d| d.device_name.clone()),
                fpr: g.fpr,
                grants: vec![(g.env, g.access)],
                by: vec![g.by],
            }),
        }
    }
    out
}
