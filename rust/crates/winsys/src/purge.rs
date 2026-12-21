//! One-time removal of the WFP filters this product's *earlier* generations
//! installed. Not a kill switch.
//!
//! MIRAGE-X has no kill-switch code path: traffic crosses a SOCKS5 loopback
//! boundary that sing-box already owns, so a per-app block list at the ALE layer
//! would enforce nothing that the routing layer does not, while adding a way to
//! leave a machine with no internet after a crash. 1.5.x and 2.0 did install
//! filters, and 2.0's `SUBLAYER_KEY`/`PROVIDER_KEY` are deliberately the same
//! GUIDs 1.5.x used, so an upgrade can find what to delete.
//!
//! What stays necessary is the door out:
//!
//! * `292vpn-svc --purge-filters`, the rescue path for "my machine has no
//!   network after an update broke halfway through";
//! * the uninstaller, which must not leave filters behind;
//! * boot cleanup, for a machine that still has 1.5.x filters from before this
//!   build was installed.
//!
//! So this module opens the engine, enumerates by *our provider key* — never by
//! remembered ids, because the session that installed them may be long gone —
//! deletes the filters, then the sublayer and provider in that order (the
//! sublayer references the provider). It cannot add a filter: there is no
//! `FwpmFilterAdd0` here, and adding one would need a review of the whole
//! fail-open/fail-closed argument, not just another call.

use vpn_proto::ErrorCode;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterCreateEnumHandle0, FwpmFilterDeleteById0,
    FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0, FwpmProviderDeleteByKey0,
    FwpmSubLayerDeleteByKey0, FWPM_FILTER0, FWPM_FILTER_ENUM_TEMPLATE0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_SESSION0,
    FWP_FILTER_ENUM_FULLY_CONTAINED,
};

/// The provider 1.5.x and 2.0 registered. Stable: changing it orphans the old
/// filters on every machine that upgrades.
#[allow(
    clippy::unusual_byte_groupings,
    reason = "grouped as the GUID's fields"
)]
pub const PROVIDER_KEY: GUID = GUID::from_u128(0x292b_0001_4f39_4a17_9c6e_2d8b_3f0a_5e11);

/// Sublayer GUID, likewise kept from the generations that wrote it.
#[allow(
    clippy::unusual_byte_groupings,
    reason = "grouped as the GUID's fields"
)]
pub const SUBLAYER_KEY: GUID = GUID::from_u128(0x6e9f6f84_292b_4a00_8f39_fa4ae1742ed1);

/// The four layers a kill switch attached to. Enumerating per layer avoids the
/// zero-layer semantics that differ between Windows versions.
const LAYERS: [GUID; 4] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];

/// `RPC_C_AUTHN_WINNT`: authenticate to the WFP RPC endpoint as ourselves.
const RPC_C_AUTHN_WINNT: u32 = 10;

/// Delete every filter, the sublayer and the provider that belong to us.
///
/// Returns the number of filters removed, so a caller can log the difference
/// between "nothing to clean" and "cleaned four stale block rules". A missing
/// sublayer or provider is not an error: this runs on machines that never had
/// them, and it must be safe to call on every boot.
pub fn purge_all() -> Result<usize, ErrorCode> {
    let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
    session.txnWaitTimeoutInMSec = 5_000;

    let mut handle: HANDLE = std::ptr::null_mut();
    let status = unsafe {
        FwpmEngineOpen0(
            std::ptr::null(),
            RPC_C_AUTHN_WINNT,
            std::ptr::null(),
            &session,
            &mut handle,
        )
    };
    if status != 0 {
        return Err(map_status(status, "FwpmEngineOpen0"));
    }

    let result = (|| -> Result<usize, ErrorCode> {
        let mut deleted = 0usize;
        for layer in LAYERS {
            for id in enumerate_ids(handle, layer)? {
                let status = unsafe { FwpmFilterDeleteById0(handle, id) };
                if status != 0 {
                    tracing::warn!(id, status, "không xoá được filter cũ khi dọn");
                } else {
                    deleted += 1;
                }
            }
        }
        // Order matters: the sublayer references the provider.
        unsafe {
            FwpmSubLayerDeleteByKey0(handle, &SUBLAYER_KEY);
            FwpmProviderDeleteByKey0(handle, &PROVIDER_KEY);
        }
        Ok(deleted)
    })();

    unsafe {
        FwpmEngineClose0(handle);
    }
    result
}

/// Filter ids belonging to our provider on `layer`.
fn enumerate_ids(handle: HANDLE, layer: GUID) -> Result<Vec<u64>, ErrorCode> {
    let mut provider = PROVIDER_KEY;
    let template = FWPM_FILTER_ENUM_TEMPLATE0 {
        providerKey: &mut provider,
        layerKey: layer,
        enumType: FWP_FILTER_ENUM_FULLY_CONTAINED,
        ..unsafe { std::mem::zeroed() }
    };

    let mut enum_handle: HANDLE = std::ptr::null_mut();
    let status = unsafe { FwpmFilterCreateEnumHandle0(handle, &template, &mut enum_handle) };
    if status != 0 {
        // No filters from our provider on this layer is the normal case on a
        // machine that never ran 1.5.x, not a failure.
        tracing::debug!(
            status,
            "không tạo được enum handle, coi như không có filter"
        );
        return Ok(Vec::new());
    }

    let mut ids = Vec::new();
    loop {
        let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
        let mut count = 0u32;
        let status = unsafe { FwpmFilterEnum0(handle, enum_handle, 64, &mut entries, &mut count) };
        if status != 0 || count == 0 {
            break;
        }
        for i in 0..count as usize {
            let entry = unsafe { *entries.add(i) };
            if !entry.is_null() {
                ids.push(unsafe { (*entry).filterId });
            }
        }
        unsafe {
            FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut std::ffi::c_void);
        }
        if count < 64 {
            break;
        }
    }

    unsafe {
        FwpmFilterDestroyEnumHandle0(handle, enum_handle);
    }
    Ok(ids)
}

fn map_status(status: u32, call: &str) -> ErrorCode {
    ErrorCode::Internal(format!("{call} trả về 0x{status:08X}"))
}

#[cfg(test)]
#[allow(
    clippy::unusual_byte_groupings,
    reason = "GUID literals keep their field grouping"
)]
mod tests {
    use super::*;

    // No test calls `purge_all`: it deletes kernel state, and a test suite must
    // never mutate the machine it is checking. The pure parts — the GUIDs, the
    // layer set, the error text — are what can be asserted here.

    #[test]
    fn every_layer_the_old_policy_touched_is_swept() {
        // Four, and specifically these four: 1.5.x and 2.0 attached their block to
        // the ALE auth layers only. A layer missing from this list is a filter that
        // survives "purge" and keeps the machine offline.
        assert_eq!(LAYERS.len(), 4);
        let wanted = [
            as_u128(&FWPM_LAYER_ALE_AUTH_CONNECT_V4),
            as_u128(&FWPM_LAYER_ALE_AUTH_CONNECT_V6),
            as_u128(&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
            as_u128(&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6),
        ];
        for layer in &LAYERS {
            assert!(
                wanted.contains(&as_u128(layer)),
                "layer {:#x} không thuộc tập mà policy cũ dùng",
                as_u128(layer)
            );
        }
        let unique: std::collections::HashSet<u128> = LAYERS.iter().map(as_u128).collect();
        assert_eq!(
            unique.len(),
            LAYERS.len(),
            "layer trùng nhau sẽ quét thiếu, không phải quét hai lần"
        );
    }

    #[test]
    fn failure_carries_the_call_and_the_ntstatus() {
        // The rescue path is run by someone with no network, reading the message
        // from a crash dialog. "purge failed" is not actionable.
        let msg = map_status(0x8032_0005, "FwpmEngineOpen0").to_string();
        assert!(msg.contains("FwpmEngineOpen0"), "{msg}");
        assert!(msg.contains("0x80320005"), "{msg}");
    }

    /// `windows_sys::core::GUID` has `from_u128` but no inverse, and the fields are
    /// the raw split, so the round trip has to be written out once.
    fn as_u128(g: &GUID) -> u128 {
        ((g.data1 as u128) << 96)
            | ((g.data2 as u128) << 80)
            | ((g.data3 as u128) << 64)
            | g.data4.iter().fold(0u128, |acc, b| (acc << 8) | *b as u128)
    }

    #[test]
    fn the_guids_are_the_ones_the_old_generations_wrote() {
        // A changed GUID turns cleanup into a silent no-op, and the machine keeps
        // a stale block filter with nothing left to name it. Pinned as the numbers
        // themselves rather than through `GUID::from_u128`, so editing the const
        // cannot move the expectation with it.
        const PROVIDER: u128 = 0x292b_0001_4f39_4a17_9c6e_2d8b_3f0a_5e11;
        const SUBLAYER: u128 = 0x6e9f_6f84_292b_4a00_8f39_fa4ae1742ed1;
        assert_eq!(as_u128(&PROVIDER_KEY), PROVIDER);
        assert_eq!(as_u128(&SUBLAYER_KEY), SUBLAYER);
        assert_ne!(PROVIDER, SUBLAYER, "hai GUID phải khác nhau");
    }
}
