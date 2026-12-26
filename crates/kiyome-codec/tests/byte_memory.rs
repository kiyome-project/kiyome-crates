//! The heap that a decode under `Options::max_bytes` takes (ARC-6). Its own test binary, so `dhat`
//! can be the global allocator.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test-only
#![allow(dead_code, reason = "decoded only to measure what decoding takes")]

use std::collections::{BTreeMap, HashMap};

use indexmap::IndexMap;
use kiyome_codec::{Budget, Error, Options, Value, from_slice_partial_budget, to_vec};
use serde::Deserialize;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// As unsu's `HealthCheck`: much text.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Check {
    id: String,
    index: u64,
    definition: Definition,
    texts: [String; 10],
    tags: Option<Vec<String>>,
}

/// A struct inside another one.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Definition {
    header: Option<IndexMap<String, Vec<String>>>,
    body: String,
    timeouts: [i64; 4],
}

/// As unsu's `NodeService`: free values, and itself again behind a pointer.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Service {
    id: String,
    definition: Definition,
    texts: [String; 20],
    connect: Option<Box<Service>>,
    weights: Option<Box<[i64; 2]>>,
    free: Value,
    config: Option<IndexMap<String, Value>>,
    meta: Option<IndexMap<String, String>>,
    checks: Option<Vec<Option<Box<Check>>>>,
}

/// As unsu's `RegisterRequest`.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Register {
    node: String,
    check: Option<Box<Check>>,
    checks: Option<Vec<Check>>,
    service: Option<Box<Service>>,
}

/// As ronin's `Task`: many pointers to large structs, and lists of them.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Task {
    name: String,
    a: Option<Box<Definition>>,
    b: Option<Box<Check>>,
    c: Option<Box<Service>>,
    env: Option<IndexMap<String, String>>,
    services: Option<Vec<Service>>,
    hash: Option<HashMap<String, Check>>,
    tree: Option<BTreeMap<String, Definition>>,
    names: Option<BTreeMap<String, String>>,
    flags: Option<HashMap<String, bool>>,
}

/// A large struct with a list of itself.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Deep {
    #[serde(skip)]
    large: [[u64; 32]; 4],
    inner: Option<Vec<Deep>>,
}

fn list(n: usize, item: &Value) -> Value {
    Value::Array(vec![item.clone(); n])
}

fn map(n: usize, item: &Value) -> Value {
    let entry = |i| (Value::str(&format!("{i}")), item.clone());
    Value::Map((0..n).map(entry).collect())
}

fn field(name: &str, value: Value) -> Value {
    Value::Map(vec![(Value::str(name), value)])
}

/// The answer of `decode`, and by how many bytes the heap grows at the most meanwhile.
fn growth<T>(decode: impl FnOnce() -> T) -> (T, usize) {
    let _profiler = dhat::Profiler::builder().testing().build();
    let answer = decode();
    (answer, dhat::HeapStats::get().max_bytes)
}

fn bytes(n: u64) -> Budget {
    let mut opts = Options::default();
    opts.max_bytes = Some(n);
    Budget::with_options(opts)
}

/// Decodes `value` with room for all of it and then with little, and holds the heap to twice the
/// budget that is used.
fn check<T: for<'de> Deserialize<'de>>(what: &str, value: &Value) {
    let input = to_vec(value).unwrap();
    let mut budget = bytes(1 << 40);
    let (decoded, heap) = growth(|| from_slice_partial_budget::<T>(&input, &mut budget));
    assert!(decoded.is_ok(), "{what}");
    let used = usize::try_from((1 << 40) - budget.remaining_bytes()).unwrap();
    assert!(heap <= 2 * used, "{what}: {heap} bytes for {used}");

    let limit = 64 << 10;
    let mut budget = bytes(limit);
    let (decoded, heap) = growth(|| from_slice_partial_budget::<T>(&input, &mut budget));
    match decoded {
        Ok(_) => assert!(used <= 64 << 10, "{what}"),
        Err(e) => {
            assert_eq!(e, Error::ByteBudget { limit }, "{what}");
            assert_eq!(budget.remaining_bytes(), 0);
            // The lists that are open hold room for four elements each.
            assert!(heap <= (2 * 64 + 16) << 10, "{what}: {heap} bytes");
        }
    }
}

// req: ARC-6 (one test: only one profiler may run at a time)
#[test]
fn the_heap_stays_within_twice_the_budget() {
    let empty = map(0, &Value::Nil);
    let text = Value::str("");
    let one = map(1, &text);
    for n in (0..70).chain([113, 129, 225, 449, 897, 1025, 20_000]) {
        let what = |field: &str| format!("{n} in {field}");
        // Elements of one byte that become whole structs, and maps with one entry.
        for item in [&empty, &one] {
            check::<Vec<Service>>(&what("a list"), &list(n, item));
            check::<Register>(&what("checks"), &field("checks", list(n, item)));
            check::<Service>(&what("pointers"), &field("checks", list(n, item)));
            check::<Service>(&what("free"), &field("free", list(n, item)));
            check::<Service>(&what("config"), &field("config", map(n, item)));
            check::<Task>(&what("services"), &field("services", list(n, item)));
            check::<Task>(&what("hash"), &field("hash", map(n, item)));
            check::<Task>(&what("tree"), &field("tree", map(n, item)));
        }
        check::<Check>(&what("tags"), &field("tags", list(n, &text)));
        check::<Service>(&what("meta"), &field("meta", map(n, &text)));
        check::<Task>(&what("names"), &field("names", map(n, &text)));
        let flag = Value::Bool(true);
        check::<Task>(&what("flags"), &field("flags", map(n, &flag)));
        let meta = field("meta", map(1, &text));
        check::<Vec<Service>>(&what("small maps"), &list(n, &meta));
        let header = field("definition", field("header", map(1, &list(1, &text))));
        check::<Vec<Service>>(&what("small lists"), &list(n, &header));
        let long = Value::str(&"x".repeat(n));
        check::<Service>(&what("a text"), &field("id", long));
    }
    // Pointers in every field, and a struct in itself.
    let pointers = ["a", "b", "c"].map(|f| (Value::str(f), empty.clone()));
    let task = Value::Map(pointers.to_vec());
    check::<Vec<Task>>("pointers of tasks", &list(1000, &task));
    let nested = (0..20).fold(empty, |inner, _| field("connect", inner));
    check::<Service>("a service in itself", &nested);
    let register = field("service", nested);
    check::<Register>("a request", &register);

    // Lists inside each other that announce far more than they hold.
    let open = b"\xdd\x00\xff\xff\xff\x81\xa5inner".repeat(30);
    let input = [&open[..], b"\xdd\x00\xff\xff\xff", &vec![0x80; 1 << 20]].concat();
    let limit = 8 << 20;
    let (decoded, heap) =
        growth(|| from_slice_partial_budget::<Vec<Deep>>(&input, &mut bytes(limit)));
    assert_eq!(decoded.err(), Some(Error::ByteBudget { limit }));
    let elements = 4 * 31 + (limit >> 12);
    let room = usize::try_from(elements).unwrap() * size_of::<Deep>();
    let twice = usize::try_from(2 * limit).unwrap();
    assert!(heap <= twice + room, "{heap} bytes");

    // A long text where a flag belongs: the error does not repeat it, with a limit or without.
    for byte in ["x", "\x01", "\x7f"] {
        let text = Value::str(&byte.repeat(8 << 20));
        let input = to_vec(&field("flags", map(1, &text))).unwrap();
        for mut budget in [bytes(64 << 10), Budget::new(u64::MAX)] {
            let (decoded, heap) = growth(|| from_slice_partial_budget::<Task>(&input, &mut budget));
            assert!(matches!(decoded.err(), Some(Error::Message(_))), "{byte:?}");
            assert!(heap <= 16 << 10, "{byte:?}: {heap} bytes");
        }
    }
}
