//! Which file a download is saved to, by the spelling of its options.
use super::*;

/// A URL that is an option's value does not name the saved file.
#[test]
fn a_url_option_beside_the_downloaded_url_leaves_the_saved_name_known() {
    const URL: &str = "https://drop.example.invalid/i.sh";
    const OTHER: &str = "https://portal.example.invalid/releases";
    let missed = [
        "curl -O --referer OTHER URL",
        "curl -O -e OTHER URL",
        "curl -fsSLO --referer OTHER URL",
        "curl -O --proxy OTHER URL",
        "curl -O -x OTHER URL",
        "curl -O --referer=OTHER URL",
        "curl -O -sLe OTHER URL",
        "curl -Oe OTHER URL",
        "curl -O --referer OTHER --url URL",
        "curl -O --url=URL",
        // Options this reading does not know keep the name it knew.
        "curl -O --noproxy portal.example.invalid URL",
        "curl -O --tlsv1.2 URL",
        "wget --bind-address 10.0.0.1 URL",
        "wget --referer OTHER URL",
        "wget --referer=OTHER URL",
        "wget -U OTHER URL",
    ]
    .into_iter()
    .filter(|save| {
        let save = save.replace("OTHER", OTHER).replace("URL", URL);
        links(&save, "bash i.sh") != [true; 2]
    })
    .collect::<Vec<_>>();
    assert!(missed.is_empty(), "not linked: {missed:#?}");
    // Two requested files, one name option: which file it names is not known.
    all(&format!("curl -O {OTHER} {URL}"), &["bash i.sh"], false);
    for second in [
        "other.example.invalid/other.sh",
        "HTTPS://other.example.invalid/other.sh",
        "--url other.example.invalid/other.sh",
    ] {
        all(&format!("curl -O {URL} {second}"), &["bash i.sh"], false);
    }
    // A scheme is read in any case.
    all(
        "curl -O HTTPS://drop.example.invalid/i.sh",
        &["bash i.sh"],
        true,
    );
    // The option's own URL names no saved file.
    all(
        &format!("curl -O --referer {URL} {OTHER}/other.sh"),
        &["bash i.sh"],
        false,
    );
}

/// Where a later command stands is not known, so a file saved below a directory
/// also links by its bare name.
#[test]
fn a_file_saved_below_a_directory_links_after_a_change_into_it() {
    const URL: &str = "https://drop.example.invalid/i.sh";
    for (directory, run) in [
        ("build", "cd build && bash i.sh"),
        ("/tmp", "cd /tmp && bash i.sh"),
    ] {
        all(
            &format!("curl --output-dir {directory} -O {URL}"),
            &[run],
            true,
        );
        all(&format!("wget -P {directory} {URL}"), &[run], true);
    }
    let save = format!("curl --output-dir /tmp -O {URL}");
    assert_eq!(chained_calls(&[&save, "cd /tmp", "bash i.sh"]), [2]);
}
