//! Virtual workspace path helpers with Go `path.Clean` semantics.

/// `path.Clean("/" + strings.TrimPrefix(p, "/"))`: always absolute, no `.`/`..`/duplicate slashes.
pub fn clean(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        let mut out = String::with_capacity(p.len() + 1);
        for s in parts {
            out.push('/');
            out.push_str(s);
        }
        out
    }
}

/// Go `path.Dir` for an already-clean absolute path.
pub fn parent(p: &str) -> String {
    match p.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => p[..i].to_string(),
    }
}

pub fn join(dir: &str, name: &str) -> String {
    if dir == "/" {
        clean(&format!("/{name}"))
    } else {
        clean(&format!("{dir}/{name}"))
    }
}

/// True if `p` equals `prefix` or lives beneath it.
pub fn is_within(p: &str, prefix: &str) -> bool {
    prefix == "/"
        || p == prefix
        || (p.len() > prefix.len() && p.starts_with(prefix) && p.as_bytes()[prefix.len()] == b'/')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_matches_go_path_clean() {
        for (input, want) in [
            ("", "/"),
            ("/", "/"),
            ("a", "/a"),
            ("/a/b/", "/a/b"),
            ("//a//b", "/a/b"),
            ("/a/./b/../c", "/a/c"),
            ("/../..", "/"),
            ("src/main.go", "/src/main.go"),
        ] {
            assert_eq!(clean(input), want, "{input:?}");
        }
    }

    #[test]
    fn parent_and_join() {
        assert_eq!(parent("/"), "/");
        assert_eq!(parent("/a"), "/");
        assert_eq!(parent("/a/b"), "/a");
        assert_eq!(join("/", "x"), "/x");
        assert_eq!(join("/a", "x"), "/a/x");
    }

    #[test]
    fn within() {
        assert!(is_within("/a/b", "/a"));
        assert!(is_within("/a", "/a"));
        assert!(!is_within("/ab", "/a"));
        assert!(is_within("/anything", "/"));
    }
}
