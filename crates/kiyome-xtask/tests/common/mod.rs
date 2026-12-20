//! Drives `kiyome_xtask::run` with the call shape of an `assert_cmd` command.

#![allow(dead_code, clippy::unwrap_used)] // each test binary uses part of this

use std::ffi::OsString;

/// Matches when the output contains the text.
pub fn contains(text: &str) -> &str {
    text
}

/// Arguments of one `xtask` invocation.
pub struct Cmd(Vec<OsString>);

/// A finished invocation.
pub struct Assert {
    code: u8,
    out: String,
    err: String,
}

/// A command line starting with the program name.
pub fn xtask() -> Cmd {
    Cmd(vec!["xtask".into()])
}

impl Cmd {
    pub fn arg(&mut self, arg: impl Into<OsString>) -> &mut Self {
        self.0.push(arg.into());
        self
    }

    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        self.0.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn assert(&mut self) -> Assert {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = kiyome_xtask::run(self.0.clone(), &mut out, &mut err);
        Assert {
            code,
            out: String::from_utf8(out).unwrap(),
            err: String::from_utf8(err).unwrap(),
        }
    }
}

impl Assert {
    pub fn success(self) -> Self {
        self.code(0)
    }

    pub fn failure(self) -> Self {
        assert_ne!(self.code, 0, "{}{}", self.out, self.err);
        self
    }

    pub fn code(self, code: u8) -> Self {
        assert_eq!(self.code, code, "{}{}", self.out, self.err);
        self
    }

    pub fn stdout(self, text: &str) -> Self {
        assert!(self.out.contains(text), "{text:?} not in {:?}", self.out);
        self
    }

    pub fn stderr(self, text: &str) -> Self {
        assert!(self.err.contains(text), "{text:?} not in {:?}", self.err);
        self
    }
}
