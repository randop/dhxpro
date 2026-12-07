//! Operator-facing text formatting for `dhxtool`.
//!
//! Storage keys and control-protocol records keep the compact 12-hex MAC
//! form. Only text printed by the tool uses colon-separated octets.

use dhxpro::mac::MacAddr;

/// Render a MAC as lowercase, colon-separated octets: `aa:bb:cc:dd:ee:ff`.
pub(crate) fn mac(mac: MacAddr) -> String {
    let [a, b, c, d, e, f] = mac.octets();
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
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
