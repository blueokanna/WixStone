//! A single supplicant session. All time values are elapsed monotonic time.
#![forbid(unsafe_code)]

use std::time::Duration;

use crate::config::{Dhcp, Timing};
use crate::protocol::{self, Encoder, Mac, Messages, Mode, Network, Request};

const MAX_ATTEMPTS: u8 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Discover,
    Identity(u8),
    Challenge(u8, [u8; 16]),
    Online,
    Backoff,
}

pub enum Effect {
    Send(Vec<u8>),
    Status(&'static str),
    Message(String),
    Renew,
    Rejected(u32),
}

pub struct Session<'a> {
    wire: Encoder<'a>,
    initial_mode: Mode,
    timing: Timing,
    dhcp: Dhcp,
    phase: Phase,
    peer: Option<Mac>,
    deadline: Option<Duration>,
    pending: Vec<u8>,
    attempts: u8,
    failures: u32,
    echo_key: Option<u32>,
    sequence: u32,
}

impl<'a> Session<'a> {
    pub fn new(wire: Encoder<'a>, timing: Timing, dhcp: Dhcp) -> Self {
        Self {
            initial_mode: wire.mode,
            wire,
            timing,
            dhcp,
            phase: Phase::Discover,
            peer: None,
            deadline: None,
            pending: Vec::new(),
            attempts: 0,
            failures: 0,
            echo_key: None,
            sequence: 0x102b,
        }
    }

    pub fn online(&self) -> bool {
        self.phase == Phase::Online
    }

    pub fn start_link(&mut self, network: Network, dhcp: Dhcp, now: Duration) -> Vec<Effect> {
        self.wire.net = network;
        self.wire.first_dhcp = dhcp == Dhcp::Reauthenticate;
        self.dhcp = dhcp;
        self.start(now)
    }

    pub fn start(&mut self, now: Duration) -> Vec<Effect> {
        self.peer = None;
        self.echo_key = None;
        self.wire.mode = self.initial_mode;
        let mut actions = vec![Effect::Status("Discovering authenticator")];
        self.send(Phase::Discover, self.wire.start(), now, &mut actions);
        actions
    }

    fn send(&mut self, phase: Phase, bytes: Vec<u8>, now: Duration, actions: &mut Vec<Effect>) {
        self.phase = phase;
        self.attempts = 1;
        self.deadline = Some(now + self.timing.timeout);
        self.pending.clone_from(&bytes);
        actions.push(Effect::Send(bytes));
    }

    fn retry(&mut self, now: Duration) -> Vec<Effect> {
        if self.attempts >= MAX_ATTEMPTS {
            return vec![];
        }
        self.attempts += 1;
        self.deadline = Some(now + self.timing.timeout);
        vec![Effect::Send(self.pending.clone())]
    }

    fn backoff(&mut self, now: Duration) {
        self.phase = Phase::Backoff;
        self.pending.clear();
        self.peer = None;
        self.deadline = Some(now + self.timing.restart);
    }

    fn schedule_heartbeat(&mut self, now: Duration) {
        let interval = if self.wire.mode == Mode::Cernet {
            self.timing.echo * 3
        } else {
            self.timing.echo
        };
        self.deadline = (!interval.is_zero()
            && (self.echo_key.is_some() || self.wire.mode == Mode::Cernet))
            .then_some(now + interval);
    }

    fn heartbeat(&mut self, now: Duration) -> Vec<Effect> {
        self.schedule_heartbeat(now);
        let Some(peer) = self.peer else { return vec![] };
        let bytes = self
            .wire
            .heartbeat(peer, self.echo_key.unwrap_or(0), self.sequence);
        self.sequence = self.sequence.wrapping_add(1);
        vec![Effect::Send(bytes)]
    }

    fn connected(&mut self, now: Duration) -> Vec<Effect> {
        self.phase = Phase::Online;
        self.sequence = 0x102b;
        self.schedule_heartbeat(now);
        let mut actions = vec![Effect::Status("Authenticated")];
        if self.wire.mode != Mode::Cernet && !self.timing.echo.is_zero() {
            if self.echo_key.is_some() {
                actions.extend(self.heartbeat(now));
            } else {
                actions.push(Effect::Status(
                    "No Ruijie key in EAP-Success, periodic heartbeat disabled",
                ));
            }
        }
        actions
    }

    pub fn update_network(&mut self, network: Network) {
        self.wire.net = network;
    }

    pub fn renewed(&mut self, network: Network, now: Duration) -> Vec<Effect> {
        self.wire.net = network;
        self.wire.first_dhcp = false;
        let previous = std::mem::replace(&mut self.dhcp, Dhcp::Off);
        if previous == Dhcp::After {
            self.connected(now)
        } else {
            self.start(now)
        }
    }

    pub fn receive(&mut self, frame: &[u8], now: Duration) -> Vec<Effect> {
        let Some((src, event)) = protocol::decode(frame, self.wire.net.mac) else {
            return vec![];
        };
        if self.phase == Phase::Backoff || self.peer.is_some_and(|peer| peer != src) {
            return vec![];
        }
        let mut actions = vec![];
        match event {
            Request::Identity(id, prompt) => {
                if self.online() {
                    actions.push(Effect::Status("Reauthenticating"));
                }
                self.peer = Some(src);
                if self.phase == Phase::Discover
                    && self.initial_mode == Mode::Standard
                    && self.wire.profile.verification == crate::profile::Verification::Auto
                    && prompt.starts_with(b"User name")
                {
                    self.wire.mode = Mode::Cernet;
                    actions.push(Effect::Status("Detected CERNET from Identity request"));
                }
                if self.phase == Phase::Identity(id) {
                    return self.retry(now);
                }
                self.send(
                    Phase::Identity(id),
                    self.wire.identity(src, id),
                    now,
                    &mut actions,
                );
            }
            Request::Challenge(id, seed)
                if matches!(self.phase, Phase::Identity(_) | Phase::Challenge(..)) =>
            {
                if self.phase == Phase::Challenge(id, *seed) {
                    return self.retry(now);
                }
                self.send(
                    Phase::Challenge(id, *seed),
                    self.wire.challenge(src, id, seed),
                    now,
                    &mut actions,
                );
            }
            Request::Notification(id, bytes) if self.peer.is_some() => {
                actions.push(Effect::Send(self.wire.notification(src, id)));
                append_message(bytes, &mut actions);
            }
            Request::Success(id, key, messages) if matches!(self.phase, Phase::Challenge(last, _) if last == id) =>
            {
                self.pending.clear();
                self.failures = 0;
                self.echo_key = key;
                append_messages(messages, &mut actions);
                if matches!(self.dhcp, Dhcp::After | Dhcp::Reauthenticate) {
                    self.deadline = None;
                    actions.push(Effect::Renew);
                } else {
                    actions.extend(self.connected(now));
                }
            }
            Request::Failure(id, messages) if self.peer.is_some() => {
                if self.online() {
                    actions.push(Effect::Status("Disconnected by authenticator"));
                    append_messages(messages, &mut actions);
                    actions.extend(self.start(now));
                } else if matches!(self.phase, Phase::Identity(last) | Phase::Challenge(last, _) if last == id)
                {
                    self.failures = self.failures.saturating_add(1);
                    actions.push(Effect::Status("Authentication rejected"));
                    append_messages(messages, &mut actions);
                    self.backoff(now);
                    if self.timing.max_fail != 0 && self.failures >= self.timing.max_fail {
                        actions.push(Effect::Rejected(self.failures));
                    }
                }
            }
            Request::Heartbeat if self.online() && self.wire.mode == Mode::Cernet => {
                return self.heartbeat(now);
            }
            _ => {}
        }
        actions
    }

    pub fn tick(&mut self, now: Duration) -> Vec<Effect> {
        if self.deadline.is_none_or(|deadline| now < deadline) {
            return vec![];
        }
        match self.phase {
            Phase::Backoff => self.start(now),
            Phase::Online => self.heartbeat(now),
            _ if self.attempts < MAX_ATTEMPTS => self.retry(now),
            _ => {
                self.backoff(now);
                vec![Effect::Status(
                    "Authentication timed out, waiting to reconnect",
                )]
            }
        }
    }

    pub fn logoff(&self) -> Option<Vec<u8>> {
        self.peer.map(|peer| self.wire.logoff(peer))
    }
}

fn append_message(bytes: &[u8], actions: &mut Vec<Effect>) {
    let text = protocol::message(bytes);
    if !text.is_empty() {
        actions.push(Effect::Message(text));
    }
}

fn append_messages(messages: Messages<'_>, actions: &mut Vec<Effect>) {
    append_message(messages.system, actions);
    append_message(messages.billing, actions);
}
