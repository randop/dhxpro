//! Operator-facing text formatting for `dhxtool`.
//!
//! Storage keys and control-protocol records keep the compact 12-hex MAC
//! form. Only text printed by the tool uses colon-separated octets.

use dhxpro::mac::MacAddr;

/// Render a MAC as lowercase, colon-separated octets: `aa:bb:cc:dd:ee:ff`.
pub(crate) fn mac(mac: MacAddr) -> String {
    let [o0, o1, o2, o3, o4, o5] = mac.octets();
    format!("{o0:02x}:{o1:02x}:{o2:02x}:{o3:02x}:{o4:02x}:{o5:02x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_uses_colon_separated_octets() {
        let address = MacAddr::parse("AA-BB-CC-DD-EE-FF").unwrap();
        assert_eq!(mac(address), "aa:bb:cc:dd:ee:ff");
    }
}
