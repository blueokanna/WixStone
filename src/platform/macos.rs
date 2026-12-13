use std::ffi::c_void;

use core_foundation::array::{CFArray, CFArrayRef};
use core_foundation::base::{CFEqual, TCFType};
use core_foundation::string::{CFString, CFStringRef};

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    static kSCNetworkInterfaceTypeEthernet: CFStringRef;
    fn SCNetworkInterfaceCopyAll() -> CFArrayRef;
    fn SCNetworkInterfaceGetInterfaceType(interface: *const c_void) -> CFStringRef;
    fn SCNetworkInterfaceGetBSDName(interface: *const c_void) -> CFStringRef;
}

pub(super) fn ethernet_names() -> Vec<String> {
    // SAFETY: CopyAll returns an owned array of SCNetworkInterfaceRef values. The array
    // outlives the borrowed interface and string references used below.
    unsafe {
        let raw = SCNetworkInterfaceCopyAll();
        if raw.is_null() {
            return Vec::new();
        }
        let interfaces: CFArray = CFArray::wrap_under_create_rule(raw);
        interfaces
            .iter()
            .filter_map(|item| {
                let kind = SCNetworkInterfaceGetInterfaceType(*item);
                if kind.is_null()
                    || CFEqual(kind.cast(), kSCNetworkInterfaceTypeEthernet.cast()) == 0
                {
                    return None;
                }
                let name = SCNetworkInterfaceGetBSDName(*item);
                (!name.is_null()).then(|| CFString::wrap_under_get_rule(name).to_string())
            })
            .collect()
    }
}
