use server_runtime::Fault;

pub(super) fn email(value: &str) -> Result<String, Fault> {
    let value = value.trim().to_ascii_lowercase();
    if value.len() > 254
        || !value.is_ascii()
        || value.contains(['\n', '\r', '\0', ' '])
        || value.parse::<lettre::Address>().is_err()
        || !value
            .rsplit_once('@')
            .is_some_and(|(_, domain)| domain.contains('.'))
    {
        return Err(Fault::Invalid);
    }
    Ok(value)
}

pub(super) fn username(value: &str) -> Result<String, Fault> {
    let name = value.strip_prefix('@').unwrap_or(value);
    if !(3..=32).contains(&name.len())
        || !name.as_bytes()[0].is_ascii_alphabetic()
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(Fault::Invalid);
    }
    Ok(name.to_ascii_lowercase())
}

pub(super) fn profile(name: &str, bio: &str) -> Result<(), Fault> {
    if name.trim().is_empty()
        || name.chars().count() > 64
        || name.chars().any(char::is_control)
        || bio.chars().count() > 256
        || bio.chars().any(|c| c.is_control() && c != '\n')
    {
        return Err(Fault::Invalid);
    }
    Ok(())
}

pub(super) fn password(value: &str) -> Result<(), Fault> {
    if !(12..=128).contains(&value.chars().count()) || value.trim().is_empty() {
        return Err(Fault::Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn normalize_local_identifiers() {
        assert_eq!(email(" Alice@Example.test ").unwrap(), "alice@example.test");
        for bad in ["missing", "@", "x@y", "a@b.test\r\nBcc: extra@b.test"] {
            assert_eq!(email(bad), Err(Fault::Invalid));
        }
        assert_eq!(username("@ALIce_42").unwrap(), "alice_42");
        for bad in ["@aa", "4ever", "a.b", "alice:other", "@tést"] {
            assert_eq!(username(bad), Err(Fault::Invalid));
        }
    }

    #[test]
    fn profile_and_password_boundaries() {
        assert!(password(&"é".repeat(12)).is_ok());
        assert!(password(&"x".repeat(11)).is_err());
        assert!(password(&"x".repeat(129)).is_err());
        assert!(profile(&"界".repeat(64), &"🙂".repeat(256)).is_ok());
        assert!(profile(" ", "").is_err());
        assert!(profile("ok", "a\0b").is_err());
    }
}
