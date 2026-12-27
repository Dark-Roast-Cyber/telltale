//! Which of its parameters `tar` reads, and which one is the archive it writes.
use super::*;

#[test]
fn the_archive_that_tar_writes_is_no_read() {
    each(
        &[
            "tar -cf FILE src",
            "tar cf FILE src",
            "tar -czf FILE src",
            "tar -vJcf FILE src",
            "tar -c -z -f FILE src",
            "tar -rf FILE src",
            "tar --create --file=FILE src",
            "tar --create --verbose --file FILE src",
            "tar -c src -f FILE",
            "tar -f FILE -c src",
            "tar -cf FILE -C /srv src",
            "sudo tar -cf FILE src",
            "bsdtar -cf FILE src",
            "bash -c 'tar -cf FILE src'",
        ],
        false,
    );
}

/// Every other parameter is packed, and so is one that only looks like the archive.
#[test]
fn what_tar_packs_is_read_however_its_archive_is_named() {
    each(
        &[
            "tar -cf a.tar FILE",
            "tar cf a.tar src FILE",
            "tar -czvf a.tgz FILE",
            "tar -cfa.tar FILE",
            "tar -cf- FILE",
            "tar -cf - FILE | gzip",
            "tar -c FILE",
            "tar cz FILE",
            "tar -c FILE -f a.tar",
            "tar -c -f a.tar FILE",
            "tar --create --file=a.tar FILE",
            "tar --create --file a.tar FILE",
            "tar --create FILE --file a.tar",
            "tar -cf a.tar -C /srv FILE",
            "tar -C /srv -cf a.tar -- FILE",
            "tar -cf a.tar -T FILE",
            "tar -cf a.tar --files-from=FILE",
            // It is packed into an archive of its own name, or beside another file.
            "tar -cf FILE FILE",
            "tar -cf other.pem FILE",
            // The archive is `z`, `-v` or `-C`.
            "tar -cfz FILE src",
            "tar cf -v FILE",
            "tar -cf -C FILE",
            // `-b` and `-V` take the rest of the word, and `-C` the next one.
            "tar -cbf FILE",
            "tar -cVf FILE",
            "tar -c -C -f FILE",
            "tar -c -- -f FILE",
            // The first file of a list is the archive, and the others are packed.
            "ls FILE other | xargs tar -cf",
            "ls FILE | xargs -I{} tar -cf a.tar {}",
        ],
        true,
    );
}
