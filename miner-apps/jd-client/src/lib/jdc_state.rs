use std::sync::atomic::{AtomicU8, Ordering};

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JdcState {
    MiningProtocolOnly = 0,
    TemplateProvider = 1,
    JobDeclaration = 2,
}

impl Default for JdcState {
    fn default() -> Self {
        JdcState::JobDeclaration
    }
}

impl From<u8> for JdcState {
    fn from(val: u8) -> Self {
        match val {
            0 => JdcState::MiningProtocolOnly,
            1 => JdcState::TemplateProvider,
            2 => JdcState::JobDeclaration,
            _ => JdcState::JobDeclaration,
        }
    }
}

impl From<u32> for JdcState {
    fn from(val: u32) -> Self {
        match val {
            0 => JdcState::MiningProtocolOnly,
            1 => JdcState::TemplateProvider,
            2 => JdcState::JobDeclaration,
            _ => JdcState::JobDeclaration,
        }
    }
}

impl From<JdcState> for u8 {
    fn from(state: JdcState) -> Self {
        state as u8
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateError {
    InvalidTransition { from: JdcState, to: JdcState },
}

impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StateError::InvalidTransition { from, to } => {
                write!(f, "Invalid state transition from {:?} to {:?}", from, to)
            }
        }
    }
}

impl std::error::Error for StateError {}

pub static JDC_STATE: AtomicU8 = AtomicU8::new(JdcState::JobDeclaration as u8);

pub fn set_jdc_state(state: JdcState) {
    JDC_STATE.store(state as u8, Ordering::SeqCst);
}

pub fn get_jd_state() -> JdcState {
    JDC_STATE.load(Ordering::SeqCst).into()
}

#[derive(Clone)]
pub struct JdcStateMachine {
    inner: Arc<AtomicU8>,
}

impl JdcStateMachine {
    pub fn new(initial_state: JdcState) -> Self {
        Self {
            inner: Arc::new(AtomicU8::new(initial_state as u8)),
        }
    }

    pub fn current_state(&self) -> JdcState {
        self.inner.load(Ordering::SeqCst).into()
    }

    pub fn transition(&self, new_state: JdcState) -> Result<(), StateError> {
        let current = self.current_state();
        if self.can_transition_to(new_state) {
            self.inner.store(new_state as u8, Ordering::SeqCst);
            Ok(())
        } else {
            Err(StateError::InvalidTransition {
                from: current,
                to: new_state,
            })
        }
    }

    pub fn can_transition_to(&self, new_state: JdcState) -> bool {
        let current = self.current_state();
        match (current, new_state) {
            (JdcState::MiningProtocolOnly, JdcState::TemplateProvider) => true,
            (JdcState::TemplateProvider, JdcState::MiningProtocolOnly) => true,
            (JdcState::TemplateProvider, JdcState::JobDeclaration) => true,
            (JdcState::JobDeclaration, JdcState::TemplateProvider) => true,
            _ => false,
        }
    }

    pub fn is_mining_protocol_only(&self) -> bool {
        self.current_state() == JdcState::MiningProtocolOnly
    }

    pub fn is_template_provider(&self) -> bool {
        self.current_state() == JdcState::TemplateProvider
    }

    pub fn is_job_declaration(&self) -> bool {
        self.current_state() == JdcState::JobDeclaration
    }

    pub fn has_template_provider(&self) -> bool {
        matches!(
            self.current_state(),
            JdcState::TemplateProvider | JdcState::JobDeclaration
        )
    }

    pub fn has_job_declarator(&self) -> bool {
        self.current_state() == JdcState::JobDeclaration
    }
}

impl Default for JdcStateMachine {
    fn default() -> Self {
        Self::new(JdcState::JobDeclaration)
    }
}

use std::sync::Arc;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_state_enum_values() {
        assert_eq!(JdcState::MiningProtocolOnly as u8, 0);
        assert_eq!(JdcState::TemplateProvider as u8, 1);
        assert_eq!(JdcState::JobDeclaration as u8, 2);
    }

    #[test]
    fn test_state_machine_valid_transitions() {
        let machine = JdcStateMachine::new(JdcState::JobDeclaration);

        assert!(machine.can_transition_to(JdcState::TemplateProvider));
        assert!(!machine.can_transition_to(JdcState::MiningProtocolOnly));

        machine.transition(JdcState::TemplateProvider).unwrap();
        assert_eq!(machine.current_state(), JdcState::TemplateProvider);

        assert!(machine.can_transition_to(JdcState::JobDeclaration));
        assert!(machine.can_transition_to(JdcState::MiningProtocolOnly));
    }

    #[test]
    fn test_state_machine_invalid_transitions() {
        let machine = JdcStateMachine::new(JdcState::MiningProtocolOnly);

        let result = machine.transition(JdcState::JobDeclaration);
        assert!(result.is_err());
    }

    #[test]
    fn test_helper_methods() {
        let machine = JdcStateMachine::new(JdcState::JobDeclaration);

        assert!(!machine.is_mining_protocol_only());
        assert!(!machine.is_template_provider());
        assert!(machine.is_job_declaration());
        assert!(machine.has_template_provider());
        assert!(machine.has_job_declarator());

        let machine = JdcStateMachine::new(JdcState::MiningProtocolOnly);
        assert!(machine.is_mining_protocol_only());
        assert!(!machine.is_template_provider());
        assert!(!machine.is_job_declaration());
        assert!(!machine.has_template_provider());
        assert!(!machine.has_job_declarator());

        let machine = JdcStateMachine::new(JdcState::TemplateProvider);
        assert!(!machine.is_mining_protocol_only());
        assert!(machine.is_template_provider());
        assert!(!machine.is_job_declaration());
        assert!(machine.has_template_provider());
        assert!(!machine.has_job_declarator());
    }

    #[test]
    fn test_global_state_functions() {
        set_jdc_state(JdcState::MiningProtocolOnly);
        assert_eq!(get_jd_state(), JdcState::MiningProtocolOnly);

        set_jdc_state(JdcState::JobDeclaration);
        assert_eq!(get_jd_state(), JdcState::JobDeclaration);
    }
}