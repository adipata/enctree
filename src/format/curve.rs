//! Whether a public point lies on its curve: the curves over prime
//! fields that SEC 1 writes points of, and Ed25519 and Ed448.
//!
//! A point that is not on its curve is no key at all, and some
//! implementations that do not check have been tricked by one into
//! giving away their private key. X25519 and X448 are not checked:
//! every u coordinate is a point of the curve or of its twist, and the
//! functions are made to accept both.

use num_bigint::BigUint;
use std::sync::LazyLock;

/// A curve y² = x³ + ax + b over the integers modulo the prime p.
struct Weierstrass {
    name: &'static str,
    p: BigUint,
    a: BigUint,
    b: BigUint,
    /// `X³ − 3X + b`: the equation as it is usually written.
    shown: &'static str,
}

fn hex(text: &str) -> BigUint {
    BigUint::parse_bytes(text.as_bytes(), 16).expect("a constant in hex")
}

/// p − 3, the a of the NIST curves.
fn minus_three(p: &str) -> (BigUint, BigUint) {
    let p = hex(p);
    let a = &p - 3u32;
    (p, a)
}

/// The parameters of SEC 2, FIPS 186-5 and RFC 5639.
static WEIERSTRASS: LazyLock<Vec<Weierstrass>> = LazyLock::new(|| {
    let nist = |name, p: &str, b: &str| {
        let (p, a) = minus_three(p);
        Weierstrass {
            name,
            p,
            a,
            b: hex(b),
            shown: "X³ − 3X + b",
        }
    };
    let brainpool = |name, p: &str, a: &str, b: &str| Weierstrass {
        name,
        p: hex(p),
        a: hex(a),
        b: hex(b),
        shown: "X³ + aX + b",
    };
    vec![
        nist(
            "P-192",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFFFFFFF",
            "64210519E59C80E70FA7E9AB72243049FEB8DEECC146B9B1",
        ),
        nist(
            "P-224",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001",
            "B4050A850C04B3ABF54132565044B0B7D7BFD8BA270B39432355FFB4",
        ),
        nist(
            "P-256",
            "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
            "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B",
        ),
        Weierstrass {
            name: "secp256k1",
            p: hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F"),
            a: BigUint::ZERO,
            b: BigUint::from(7u32),
            shown: "X³ + 7",
        },
        brainpool(
            "brainpoolP256r1",
            "A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377",
            "7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9",
            "26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B6",
        ),
        nist(
            "P-384",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF",
            "B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF",
        ),
        brainpool(
            "brainpoolP384r1",
            "8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA197FB71123ACD3A729901D1A71874700133107EC53",
            "7BC382C63D8C150C3C72080ACE05AFA0C2BEA28E4FB22787139165EFBA91F90F8AA5814A503AD4EB04A8C7DD22CE2826",
            "04A8C7DD22CE28268B39B55416F0447C2FB77DE107DCD2A62E880EA53EEB62D57CB4390295DBC9943AB78696FA504C11",
        ),
        brainpool(
            "brainpoolP512r1",
            "AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C68528AA6056583A48F3",
            "7830A3318B603B89E2327145AC234CC594CBDD8D3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CA",
            "3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CADC083E67984050B75EBAE5DD2809BD638016F723",
        ),
        nist(
            "P-521",
            "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
            "0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00",
        ),
    ]
});

/// Whether `n` is a square modulo the odd prime `p` (Euler's
/// criterion); zero is.
fn square(n: &BigUint, p: &BigUint) -> bool {
    let n = n % p;
    n == BigUint::ZERO || n.modpow(&((p - 1u32) >> 1u32), p) == BigUint::from(1u32)
}

/// The inverse of `n` modulo the prime `p`: n^(p−2).
fn inverse(n: &BigUint, p: &BigUint) -> BigUint {
    n.modpow(&(p - 2u32), p)
}

/// A point as SEC 1 writes it: its form byte, X, and Y unless it is
/// compressed.
fn sec1(curve: &Weierstrass, bytes: &[u8]) -> Result<(), String> {
    let Some((&form, coordinates)) = bytes.split_first() else {
        return Ok(());
    };
    let name = curve.name;
    let p = &curve.p;
    let (x, y) = match form {
        2 | 3 => (coordinates, None),
        4 | 6 | 7 if coordinates.len() % 2 == 0 => {
            let (x, y) = coordinates.split_at(coordinates.len() / 2);
            (x, Some(y))
        }
        _ => return Ok(()),
    };
    let x = BigUint::from_bytes_be(x);
    if &x >= p {
        return Err(format!(
            "X is not below the prime of the field of {name}, so this is no point of it"
        ));
    }
    let rhs = (x.modpow(&BigUint::from(3u32), p) + &curve.a * &x + &curve.b) % p;
    let Some(y) = y else {
        return if square(&rhs, p) {
            Ok(())
        } else {
            Err(format!(
                "no point of {name} has this X: {} is not a square modulo p",
                curve.shown
            ))
        };
    };
    let y = BigUint::from_bytes_be(y);
    if &y >= p {
        return Err(format!(
            "Y is not below the prime of the field of {name}, so this is no point of it"
        ));
    }
    if (&y * &y) % p != rhs {
        return Err(format!(
            "the point is not on {name}: Y² ≠ {} modulo p",
            curve.shown
        ));
    }
    let odd = y.bit(0);
    match form {
        6 if odd => Err("the form says Y is even, but it is odd".to_string()),
        7 if !odd => Err("the form says Y is odd, but it is even".to_string()),
        _ => Ok(()),
    }
}

/// A twisted Edwards curve a·x² + y² = 1 + d·x²·y², and how its points
/// are written: Y little-endian, with the sign of X in the top bit.
struct Edwards {
    name: &'static str,
    p: BigUint,
    /// −1 for Ed25519, 1 for Ed448.
    a_is_one: bool,
    d: BigUint,
    len: usize,
}

static EDWARDS: LazyLock<[Edwards; 2]> = LazyLock::new(|| {
    // RFC 8032, 5.1 and 5.2.
    let p25519 = (BigUint::from(1u32) << 255u32) - 19u32;
    let d25519 = (&p25519 - 121665u32) * inverse(&BigUint::from(121666u32), &p25519) % &p25519;
    let p448 = (BigUint::from(1u32) << 448u32) - (BigUint::from(1u32) << 224u32) - 1u32;
    let d448 = &p448 - 39081u32;
    [
        Edwards {
            name: "Ed25519",
            p: p25519,
            a_is_one: false,
            d: d25519,
            len: 32,
        },
        Edwards {
            name: "Ed448",
            p: p448,
            a_is_one: true,
            d: d448,
            len: 57,
        },
    ]
});

/// RFC 8032, 5.1.3 and 5.2.3: decoding fails where Y is out of range,
/// or no X goes with it.
fn edwards(curve: &Edwards, bytes: &[u8]) -> Result<(), String> {
    let name = curve.name;
    let p = &curve.p;
    let Some(&last) = bytes.last() else {
        return Ok(());
    };
    if bytes.len() != curve.len {
        return Ok(());
    }
    if curve.len == 57 && last & 0x7f != 0 {
        return Err(format!(
            "the last byte of an {name} point holds the sign of X and nothing else"
        ));
    }
    let sign = last >> 7;
    let mut y = bytes.to_vec();
    *y.last_mut().expect("not empty") &= 0x7f;
    let y = BigUint::from_bytes_le(&y);
    if &y >= p {
        return Err(format!(
            "Y is not below the prime of the field of {name}, so this is no point of it"
        ));
    }
    // x² = (y² − 1) / (d·y² − a).
    let one = BigUint::from(1u32);
    let yy = &y * &y % p;
    let u = (&yy + p - &one) % p;
    let dyy = &curve.d * &yy % p;
    let v = if curve.a_is_one {
        (dyy + p - &one) % p
    } else {
        (dyy + &one) % p
    };
    let xx = u * inverse(&v, p) % p;
    if !square(&xx, p) {
        return Err(format!("no point of {name} has this Y"));
    }
    if xx == BigUint::ZERO && sign == 1 {
        return Err("X is 0 here, so its sign bit must be 0".to_string());
    }
    Ok(())
}

/// Whether the points of a curve can be checked.
pub fn checked(curve: &str) -> bool {
    WEIERSTRASS.iter().any(|c| c.name == curve) || EDWARDS.iter().any(|c| c.name == curve)
}

/// Whether a public point lies on the curve: nothing where the curve
/// is not one of those above.
pub fn check(curve: &str, bytes: &[u8]) -> Option<Result<(), String>> {
    if let Some(curve) = WEIERSTRASS.iter().find(|c| c.name == curve) {
        return Some(sec1(curve, bytes));
    }
    EDWARDS
        .iter()
        .find(|c| c.name == curve)
        .map(|curve| edwards(curve, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The generator of P-256 (FIPS 186-5), and what is near it.
    #[test]
    fn the_generator_of_p256() {
        let x = "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296";
        let y = "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5";
        let point = unhex(&format!("04{x}{y}"));
        assert_eq!(check("P-256", &point), Some(Ok(())));
        assert_eq!(check("P-256", &unhex(&format!("02{x}"))), Some(Ok(())));
        // Y is odd: the hybrid form must say so.
        assert_eq!(check("P-256", &unhex(&format!("07{x}{y}"))), Some(Ok(())));
        assert!(
            check("P-256", &unhex(&format!("06{x}{y}")))
                .unwrap()
                .is_err()
        );
        let mut off = point.clone();
        off[64] ^= 1;
        assert!(check("P-256", &off).unwrap().is_err());
        // Not a point of the other curves of its size.
        assert!(check("secp256k1", &point).unwrap().is_err());
        assert!(check("brainpoolP256r1", &point).unwrap().is_err());
        assert_eq!(check("X25519", &point), None);
    }

    /// The base point of Ed25519 (RFC 8032): Y = 4/5.
    #[test]
    fn the_base_point_of_ed25519() {
        let base = unhex("5866666666666666666666666666666666666666666666666666666666666666");
        assert_eq!(check("Ed25519", &base), Some(Ok(())));
        // Y = 2 has no X.
        let mut two = vec![0u8; 32];
        two[0] = 2;
        assert!(check("Ed25519", &two).unwrap().is_err());
        // Y = 1 is the neutral element, whose X is 0 and has no sign.
        let mut one = vec![0u8; 32];
        one[0] = 1;
        assert_eq!(check("Ed25519", &one), Some(Ok(())));
        one[31] = 0x80;
        assert!(check("Ed25519", &one).unwrap().is_err());
    }

    /// 2·G on each curve, and an Ed448 key, as Python's `cryptography`
    /// wrote them: the constants above are right.
    #[test]
    fn points_written_elsewhere_are_on_their_curves() {
        let points = [
            (
                "P-192",
                "04dafebf5828783f2ad35534631588a3f629a70fb16982a888dd6bda0d993da0fa46b27bbc141b868f59331afa5c7e93ab",
            ),
            (
                "P-224",
                "04706a46dc76dcb76798e60e6d89474788d16dc18032d268fd1a704fa61c2b76a7bc25e7702a704fa986892849fca629487acf3709d2e4e8bb",
            ),
            (
                "P-256",
                "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc4766997807775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1",
            ),
            (
                "secp256k1",
                "04c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee51ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a",
            ),
            (
                "brainpoolP256r1",
                "04743cf1b8b5cd4f2eb55f8aa369593ac436ef044166699e37d51a14c2ce13ea0e36ed163337deba9c946fe0bb776529da38df059f69249406892ada097eeb7cd4",
            ),
            (
                "P-384",
                "0408d999057ba3d2d969260045c55b97f089025959a6f434d651d207d19fb96e9e4fe0e86ebe0e64f85b96a9c75295df618e80f1fa5b1b3cedb7bfe8dffd6dba74b275d875bc6cc43e904e505f256ab4255ffd43e94d39e22d61501e700a940e80",
            ),
            (
                "brainpoolP384r1",
                "042282bc382a2f4dfcb95c3495d7b4fd590ad520b3eb6be4d6ec2f80c4e0f70df87c4ba74a09b553ebb427b58df9d59fca0edda83773ac68735768d14a24f37a57ce9bedbc170921ce4d89dd051728fc3eb4b4ea69ab64fc288f1b29502b6e1d30",
            ),
            (
                "brainpoolP512r1",
                "049f4945f680edf9800a63285758f399b3d18d8141b8a18064a30d3035f4cb6581957877f3a8f0f72597116e702915a4f4f698f404089a4cc5080447def02f48506d6b4b188b699c5649826b716292f29d149ce1238d3f1e0f5a2c366b03e5d1b2fdf99bb1709c700fa5c3b602b0960cbf63a42e4181fd929ce269ad21be592e71",
            ),
            (
                "P-521",
                "0400433c219024277e7e682fcb288148c282747403279b1ccc06352c6e5505d769be97b3b204da6ef55507aa104a3a35c5af41cf2fa364d60fd967f43e3933ba6d783d00f4bb8cc7f86db26700a7f3eceeeed3f0b5c6b5107c4da97740ab21a29906c42dbbb3e377de9f251f6b93937fa99a3248f4eafcbe95edc0f4f71be356d661f41b02",
            ),
            (
                "Ed448",
                "18d0a70e42a742dfb561279893385061d7b4dad8f6feed4791eaab66b2f4a4f02fc09462a8bfb1842d0bac60e8a1b3e55ba2407f33226f3800",
            ),
        ];
        for (curve, point) in points {
            let point = unhex(point);
            assert_eq!(check(curve, &point), Some(Ok(())), "{curve}");
            if curve.starts_with("Ed") {
                continue;
            }
            // Compressed, with the parity of Y.
            let n = (point.len() - 1) / 2;
            let compressed = [&[2 | (point[2 * n] & 1)][..], &point[1..=n]].concat();
            assert_eq!(check(curve, &compressed), Some(Ok(())), "{curve}");
            let mut off = point.clone();
            off[1] ^= 1;
            assert!(check(curve, &off).unwrap().is_err(), "{curve}");
        }
    }
}
