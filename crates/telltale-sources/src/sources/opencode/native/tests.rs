use super::*;

fn budget(bytes: usize, rows: usize) -> SqliteAdmission {
    SqliteAdmission {
        byte_limit: bytes,
        row_limit: rows,
        ..Default::default()
    }
}
fn owned() -> usize {
    OWNED_SQLITE_ROWS.with(std::cell::Cell::get)
}
fn reset_owned() {
    OWNED_SQLITE_ROWS.with(|count| count.set(0));
}
fn stream(
    conn: &Connection,
    sql: &str,
    admission: &mut SqliteAdmission,
) -> Result<Vec<Value>, SourceReadError> {
    let mut values = Vec::new();
    stream_sqlite_rows(&mut conn.prepare(sql)?, [], admission, None, |value| {
        values.push(value);
        Ok(())
    })?;
    Ok(values)
}
#[test]
fn sqlite_admission_occurrences_numeric_null_and_conversion_parity() {
    let conn = Connection::open_in_memory().unwrap();
    // Duplicate keys overwrite only after both occurrences have been charged.
    let sql = "select 1 as x, 2.0 as x, null as n, x'ff00' as b, cast(x'ff0061' as text) as t";
    let mut exact = budget(5 + 16 + 2 + 3, 1);
    let values = stream(&conn, sql, &mut exact).unwrap();
    assert_eq!(exact.bytes, 26);
    assert_eq!(exact.rows, 1);
    assert_eq!(values[0]["x"], 2.0);
    assert_eq!(values[0]["n"], Value::Null);
    assert_eq!(values[0]["b"], "<blob:2 bytes>");
    assert_eq!(values[0]["t"], "\u{fffd}\0a");
    reset_owned();
    let mut insufficient = budget(25, 1);
    assert!(stream(&conn, sql, &mut insufficient).is_err());
    assert_eq!(owned(), 0);
    assert_eq!((insufficient.bytes, insufficient.rows), (0, 0));
    let mut cell = budget(100, 1);
    cell.cell_limit = 2;
    assert!(stream(&conn, "select cast(x'ff0061' as text) as t", &mut cell).is_err());
    assert_eq!(owned(), 0);
    // Name charges use UTF-8 bytes, not characters, and do not charge empty results.
    let mut empty = budget(0, 0);
    assert!(
        stream(&conn, "select null as é where 0", &mut empty)
            .unwrap()
            .is_empty()
    );
    assert_eq!((empty.bytes, empty.rows), (0, 0));
    empty.cell_limit = 1;
    assert!(stream(&conn, "select null as é where 0", &mut empty).is_err());
    assert_eq!(owned(), 0);
}
#[test]
fn sqlite_admission_utf16_uses_exposed_utf8_bytes() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("pragma encoding='UTF-16le'; create table sample (t text); insert into sample values ('é😀');").unwrap();
    let encoding: String = conn
        .query_row("pragma encoding", [], |row| row.get(0))
        .unwrap();
    assert_eq!(encoding, "UTF-16le");
    let mut exact = budget(7, 1);
    exact.cell_limit = 6;
    assert_eq!(
        stream(&conn, "select t from sample", &mut exact).unwrap()[0]["t"],
        "é😀"
    );
    assert_eq!(exact.bytes, 7);
    reset_owned();
    let mut short = budget(7, 1);
    short.cell_limit = 5;
    assert!(stream(&conn, "select t from sample", &mut short).is_err());
    assert_eq!(owned(), 0);
}
#[test]
fn sqlite_admission_lookahead_rejects_before_owning_oversized_payload() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "create table sample(id text, payload blob);
            insert into sample values('a', null);
            insert into sample values('b', zeroblob(8388609));",
    )
    .unwrap();
    reset_owned();
    let mut admission = SqliteAdmission::default();
    let error = stream_sqlite_rows(
        &mut conn.prepare("select * from sample order by id").unwrap(),
        [],
        &mut admission,
        Some(1),
        |_| Ok(()),
    )
    .unwrap_err();
    assert!(matches!(
        error,
        SourceReadError::Bounded(crate::source_read::BoundedReadError::LimitExceeded)
    ));
    assert_eq!(owned(), 1, "the row past the limit is never owned");
    assert_eq!(admission.rows, 1);
    reset_owned();
    let mut admission = SqliteAdmission::default();
    assert!(stream(&conn, "select * from sample order by id", &mut admission).is_err());
    assert_eq!(
        owned(),
        1,
        "an oversized cell is rejected before it is owned"
    );
}
