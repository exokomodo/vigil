# No Image Data (`CC0-1.0`)

**Vigil never stores or sends a screenshot, a photo, a video or any other image of what someone sees, not even
blurred or reduced.** Reports say what kind of thing happened, when, and in which app or domain.

No Vigil client captures the screen today. The rule is there so that none can start to send pictures unnoticed,
and so that a server never becomes a place where they collect.

## What the build checks

These tests run in CI on every change to the Rust code, and a failure fails the build.

| Check | Where |
| --- | --- |
| Every database column, and every serialized Rust field that can hold more than a number, is in a reviewed list. A new one fails until someone adds it. One that is named after media, or that holds a frame, fails even then | [`image_data_schema.rs`](../crates/vigil-server/tests/image_data_schema.rs) |
| Images sent to each route where a device or a user can write text are in no table afterwards, and in no alert | [`image_data_removal.rs`](../crates/vigil-server/tests/image_data_removal.rs) |
| A frame given to the on-device classifier pipeline is overwritten with zeros before the pipeline returns, whatever it decides and also when the classifier panics. A frame cannot be copied or serialized | [`vigil-ai/src/lib.rs`](../crates/vigil-ai/src/lib.rs) |
| A run of the pipeline leaves no file behind. On Linux, it makes no `write` call at all | [`no_disk_writes.rs`](../crates/vigil-ai/tests/no_disk_writes.rs) |

## What the server does with an image

`crates/vigil-core/src/media.rs` recognizes:

- `data:` URIs of images and video;
- base64, hex or byte arrays that start like PNG, JPEG, GIF, TIFF, WebP, HEIC, AVIF, MP4 or WebM;
- any run of base64 or hex longer than 511 characters, and any array of more than 1,023 bytes;
- in event metadata, image and video content types such as `image/png`.

Keys, digests and signatures are shorter than that and stay as they are.

| Where it is found | What happens |
| --- | --- |
| Event metadata | The event is stored and alerts as usual, because it may report tampering. The value is replaced by `{"removed": "image_data", "bytes": 48213}` |
| An event ID or the health flags in a heartbeat | The report is accepted and the text is replaced |
| An access request, a check-in, a suggestion of what to block, the release key holders that a device reports, or the name and platform of a new device | Refused with a `400` that does not repeat the text |
| An Apple MDM check-in | Refused with a `400`, except that a `CheckOut` is recorded without the text |
| The response to an Apple MDM command | The result is recorded without the response. Only the first two kinds of data in the list above are recognized here, because these responses may hold certificates |

Whatever is removed from events or health flags is counted in the audit log as `IMAGE_DATA_REMOVED`, with the
number and size of the values and nothing about their content.

## What this does not prove

- **The server recognizes how images usually look.** It does not recognize one that is encrypted, cut into short
  pieces, or encoded in an unusual way. The check guards against mistakes in a client, not against someone who is
  determined to send a picture.
- **What a moderator writes is not checked**, apart from check-ins and the reason for declining a suggestion: names, reasons, policies, alert channel settings
  and the profiles they install on Apple devices.
- **Rows that an earlier version stored are not searched.**
- **The list of fields covers the Rust crates.** The Swift and Kotlin shims, the browser extension and the web console
  are not read, and neither is JSON that code builds without a type.
- **The memory test covers the pipeline's own frame.** A classifier added later could copy pixels while it reads
  them, and the operating system could write memory to swap.
- **The `write` counter does not see memory-mapped files or network traffic.** The pipeline has no code for either.

## License

This documentation is dedicated to the public domain by **ExoKomodo (2026)** under
**[CC0 1.0 Universal](../data/LICENSE)** (`CC0-1.0`).
