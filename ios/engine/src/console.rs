// SPDX-License-Identifier: MPL-2.0
use puddle::{orders::{Assertion, Hex32, Order}, service::phone::{RunningPools, Snapshot, State}};

use crate::{Engine, EngineError, Pool, Result, Transfer, guarded};

#[derive(uniffi::Enum, PartialEq, Eq, Debug)]
pub enum ConsoleState {
    SignedOut, Waiting { approval: String }, Linked, Expired, Disconnected, OtherPasskeys,
}

impl From<State> for ConsoleState {
    fn from(state: State) -> Self {
        match state {
            State::SignedOut => Self::SignedOut,
            State::Waiting(approval) => Self::Waiting { approval },
            State::Linked => Self::Linked,
            State::Expired => Self::Expired,
            State::Disconnected => Self::Disconnected,
            State::OtherPasskeys => Self::OtherPasskeys,
        }
    }
}

#[uniffi::export]
impl Engine {
    pub fn console_state(&self) -> Result<ConsoleState> {
        guarded(|| self.console.lock().unwrap().state(&*self.keys).map(Into::into)
            .map_err(|_| EngineError::other("Can’t read console sign-in.")))
    }

    pub fn console_begin(&self, name: String, transfer: std::sync::Arc<Transfer>) -> Result<ConsoleState> {
        guarded(|| {
            let mut console = self.console.lock().unwrap();
            let result = self.runtime.block_on(transfer.run(console.begin(&*self.keys, name)))?;
            result.map(Into::into).map_err(|_| EngineError::other("Can’t start sign-in. Check your connection and try again."))
        })
    }

    pub fn console_step(&self, transfer: std::sync::Arc<Transfer>) -> Result<ConsoleState> {
        guarded(|| {
            let mut console = self.console.lock().unwrap();
            let result = self.runtime.block_on(transfer.run(console.step(&self.base, self.keys.clone(), self)))?;
            result.map(Into::into).map_err(|_| EngineError::other("Can’t reach the console. Puddle will try again."))
        })
    }

    pub fn console_cancel(&self) -> Result<ConsoleState> {
        guarded(|| self.console.lock().unwrap().cancel(&*self.keys).map(Into::into)
            .map_err(|_| EngineError::other("Can’t cancel sign-in.")))
    }

    pub fn console_sign_out(&self) -> Result<()> {
        guarded(|| {
            let mut console = self.console.lock().unwrap();
            puddle::service::pools::check_sign_out(&self.base)
                .map_err(|e| EngineError::other(&e.to_string()))?;
            console.sign_out(&*self.keys)
                .map_err(|_| EngineError::other("Can’t clear console sign-in."))
        })
    }
}

impl Engine {
    /// Do not hold the session map while looking at a pool. A Files extension
    /// can keep a pool closed until the next time this app runs.
    fn console_pools(&self) -> Vec<std::sync::Arc<Pool>> {
        self.sessions.lock().unwrap().values().cloned().collect()
    }

    fn console_pool(&self, id: &str) -> Option<std::sync::Arc<Pool>> {
        self.console_pools().into_iter().find(|pool| {
            pool.call(|s| Ok(s.console_pool_id() == id)).unwrap_or(false)
        })
    }
}

impl RunningPools for Engine {
    fn snapshots(&self, machine: &str) -> Vec<Snapshot> {
        self.console_pools().iter().filter_map(|p| p.call(|s| Ok(s.phone_snapshot(machine))).ok()).collect()
    }

    fn publish<T>(&self, operation: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<T> {
        let _enrollment = self.enrollment.lock().unwrap();
        operation()
    }

    fn execute(&self, order: &Order, assertion: &Assertion) -> Option<anyhow::Result<String>> {
        let pool = self.console_pool(&order.pool_id)?;
        pool.call(|s| Ok(s.run_console_order(order, assertion))).ok()
    }

    fn welcomes(&self, pool: &str, order: &Hex32) -> Option<anyhow::Result<Vec<(String, String)>>> {
        self.console_pool(pool)?.call(|s| Ok(s.console_welcomes(order))).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::App;

    #[test]
    fn signing_out_works_offline_and_does_not_remove_pools() {
        let app = App::new();
        let engine = app.engine;
        engine.create("Local".into(), "iPhone".into()).unwrap();
        assert_eq!(engine.console_state().unwrap(), ConsoleState::SignedOut);
        engine.console_sign_out().unwrap();
        assert_eq!(engine.pools().unwrap()[0].name, "Local");
    }
}
