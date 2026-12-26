// SPDX-License-Identifier: MPL-2.0
//! Throwaway iOS feasibility harness.
#![cfg(target_os = "ios")]
#![allow(dead_code, unused_imports)]

mod config;
mod crypto;
mod gate;
mod index;
mod layout;
mod members;
mod node;
mod settings;
mod share;
mod swarm;
mod wire;
