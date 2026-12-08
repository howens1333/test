# CM-170 / SE323 protocol research

Status: static reverse-engineering notes from the uploaded SE323 V4.5 installer. No commands have been sent to a physical meter. The protocol below has not yet been runtime-verified against the CM-170.

## Device identity

- USB VID: `0x04D9`
- USB PID: `0xE000`
- The device exposes a vendor-defined HID interface (usage page `0xFF00`, usage `0x01`).
- The Windows library is `HTUSB.dll`; it uses HID APIs plus `ReadFile`/`WriteFile`, not a serial/COM interface.
- SE323 opens the VID/PID above directly.

## HTUSB transport layer

SE323 imports `HTUSB_Open`, `HTUSB_Close`, `HTUSB_SetTimeouts`, `HTUSB_FlushQueue`, `HTUSB_WriteCmd`, `HTUSB_ReadData`, and `HTUSB_WriteData`.

The DLL uses an 8-byte feature-report control buffer to select an operation. In the Windows HID API buffer, byte 0 is the zero report-ID/reserved byte; the feature header begins at byte 1.

Operation selectors observed in the feature header:

| Header byte 1 | Operation |
|---|---|
| `0x01` | Write command |
| `0x02` | Read command |
| `0x03` | Write data |
| `0x04` | Read data |
| `0x05` | Write event |
| `0x06` | Read event |

### WriteCmd framing

`HTUSB_WriteCmd(data, length)` writes an 8-byte feature buffer whose application header begins:

- header[0] = `0x43`
- header[1] = `0x01`
- header[2] = low byte of length
- header[3] = high byte of length
- header[4...7] = zero

For a seven-byte command, the eight-byte feature payload passed by the DLL is:

```text
43 01 07 00 00 00 00 00
```

The Windows HID feature-report buffer includes its separate leading report-ID/reserved byte, so the corresponding Windows buffer is:

```text
00 43 01 07 00 00 00 00 00
```

### Disassembly evidence

This layout is confirmed from the archived `HTUSB.dll` in this repository, not inferred from the current Swift implementation:

- The DLL is PE32/i386 with image base `0x62000000`.
- Its export table resolves `HTUSB_WriteCmd` to RVA `0x1D70`, VA `0x62001D70`.
- At function entry, the 8-byte local feature buffer is zero-initialized.
- The function copies the low byte of the length into feature-header offset 2, shifts the length right by 8, and writes the high byte at offset 3.
- It passes a pointer to this 8-byte buffer and the length `8` to the internal feature-report helper.

In the instruction stream, the low-byte store is `mov BYTE PTR [esp+0x1e],al` immediately before `add esp,0x4`; after that stack adjustment, the feature buffer begins at `[esp+0x18]`, making the store offset 2. The high-byte store is `mov BYTE PTR [esp+0x1b],al` after the adjustment, making it offset 3. The initial zero stores cover the remaining header bytes.

The command itself is sent through the output-report path in chunks. The count-plus-payload portion of each packet begins with a one-byte payload count. The low-level Windows WriteFile helper wraps that portion in an output-report buffer with a leading zero report-ID slot. For a seven-byte command, the count-plus-payload portion is:

```text
07 02 <command> 00 00 00 <sequence-or-zero> 03
```

The Windows-side WriteFile buffer also has its leading zero report-ID slot. When translating this to IOKit, pass report ID 0 through the API's reportID argument and do not automatically duplicate it as an ordinary data byte.

### ReadData framing

`HTUSB_ReadData(data, 32)` selects operation `0x04` using this Windows-side feature buffer:

```text
00 43 04 20 00 00 00 00
```

Input reports are reassembled by the DLL. The first byte of each physical input report is a payload-byte count; the bytes after it are appended until the requested logical length is satisfied. The logical response passed to SE323 is 32 bytes.

The Windows HidD buffer conventions must be translated carefully to macOS IOKit. In particular, do not blindly copy the Windows leading report-ID byte into an IOKit data buffer without checking the API's report-ID semantics.

## Live real-time reading protocol

### Initial identification

SE323 first uses command `K`:

```text
02 4B 00 00 00 00 03
```

It opens the device, sets 1000 ms timeouts, writes the command, flushes, reads 32 logical bytes, and closes the handle. The expected identification response has:

- byte 0 = `0x04`
- byte 31 = `0x05`
- bytes 23–25 = ASCII `323`

### Live sample polling

The real-time timer polls using command `A`:

```text
02 41 00 00 00 <sequence> 03
```

The sequence byte increments on each poll. The command is sent using `HTUSB_WriteCmd`; the queue is flushed; then `HTUSB_ReadData` retrieves a 32-byte logical response. The Windows implementation opens and closes the HID handle around each poll.

A valid live frame has:

- byte 0 = `0x02`
- byte 31 = `0x03`
- byte 30 echoes the poll sequence

If the sequence does not match, SE323 sends a separate `Q` command. The exact resynchronization semantics of `Q` are not yet fully understood.

The SE323 registry/UI setting `RealTimeRate` controls the real-time sampling interval. Static analysis shows a default value of `0.2` seconds when no saved value is available; the user can change this in the Real-Time Graph UI. This is the Windows application's default, not a guarantee about the user's saved setting.

### SPL decoding

The 32-byte logical response is stored at the same 32-byte buffer used by the app. The parser reads:

- response[1] as a status bitfield
- response[3] as the range selector
- response[4] as a measurement-field selector

The main SPL value is an unsigned big-endian 16-bit value, scaled by 0.1 dB:

- Default: `(response[5] << 8) | response[6]`
- When response[1] bit `0x04` is set and response[4] is `0x11`: use response[11:12]
- When response[1] bit `0x04` is set and response[4] is `0x22`: use response[13:14]
- Otherwise, use response[5:6]

Then:

```text
dB = rawValue * 0.1
```

This converted value is passed into the real-time graph sample series and the graph's min/max tracking.

### Range selector

The range selector in response[3] is mapped by the UI/parser:

| response[3] | Meter range |
|---|---|
| `0x11` | Low: 30–90 dB |
| `0x22` | Medium: 50–110 dB |
| `0x44` | High: 70–130 dB |
| `0x88` | Auto: 30–130 dB |

The status byte also drives A/C and FAST/SLOW indicators and other control-panel state. The polarity and exact names of all those status bits should be confirmed before relying on them for exported metadata. response[4] alternate-field meanings beyond the selector values above are also not yet conclusively named.

## Separate functions (not required for live SPL)

### Stored Data Logger retrieval

The stored-memory download path is separate from live readings:

- Uppercase `P` starts the metadata/query path.
- Its response uses start/end markers `0x04` and `0x05`.
- A 24-bit data-length field is read from the metadata response.
- Lowercase `p` is used in the subsequent chunked memory-transfer loop.

Do not treat `P/p` as the live reading protocol.

### Meter clock synchronization

A separate setup routine sends a `tc` command, then uses `HTUSB_WriteData` to send a 32-byte data block containing time/date fields encoded in BCD. This is clock synchronization, not required for live SPL capture.

### Control-panel actions

SE323 also sends one-character commands `R`, `L`, `M`, `C`, `F`, and `N` through a send-only helper with shorter timeouts. They are separate control-panel actions; the precise meaning of every character has not been established. They are not part of the repeated live `A` poll.

The Real-Time Graph's Run/Stop behavior is implemented by the Windows application's timer/graph flow; the live poller itself is the repeated `A` transaction. This is distinct from starting/stopping the meter's on-device Data Logger recording.

### Important distinction: SE323 K reply versus R8080 K reply

The original SE323 application analysis above records a 32-byte K/status response
with `04` at byte 0, `05` at byte 31, and ASCII `323` at bytes 23–25. The
independent R8080 protocol notes describe K as an opaque status reply and report
the same `323` fragment at bytes 23–25, but do not establish a stable
`04…05` envelope for every R8080 capture. For the CM-170 implementation,
prefer the target SE323 application's static behavior over assuming the R8080
response envelope is identical.

The K request sent by SE323 is exactly
`02 4B 00 00 00 00 03`; byte 5 is fixed at zero. It is not a rolling A-poll
sequence. A measurement response is a separate `02…03` frame and has its own
echoed tag at byte 30.

The K response check is a protocol compatibility check, not unique proof of a
Galaxy CM-170: the USB VID/PID identifies the Holtek bridge, and the `323`
fragment is not a unique device serial number.

## Mac implementation checklist

1. Implement the Windows HID feature/output/input framing using macOS IOKit semantics (report-ID handling requires careful translation).
2. Implement the `K` identification handshake and validate the `323` model signature.
3. Implement the `A` request with an incrementing sequence byte and read/reassemble a 32-byte response.
4. Validate response markers and echoed sequence; investigate `Q` resynchronization before depending on it.
5. Decode SPL and range; verify readings against the meter LCD before enabling persistent recording.
6. Confirm A/C and FAST/SLOW status-bit polarity before exporting those fields as measurement metadata.
7. Keep stored-memory download (`P/p`) and clock synchronization (`tc`) out of the initial live-monitor implementation.

## Confidence / limitations

High confidence from static code inspection: VID/PID, command letters and framing structure, K/A request payloads, 32-byte live frame markers, sequence position, range selector values, SPL word selection, and 0.1 dB scale.

Not yet runtime-verified: macOS feature-report buffer sizing/report-ID translation, exact `Q` recovery behavior, A/C and FAST/SLOW status-bit polarity, and actual LCD-matched live readings. No physical meter commands have been sent during this investigation.
