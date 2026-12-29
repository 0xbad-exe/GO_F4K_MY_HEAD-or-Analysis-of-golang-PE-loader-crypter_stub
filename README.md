# GO_F4K_MY_HEAD — Analysis of Golang PE Loader/Crypter Stub

<p align="center">
<img width="1536" height="1024" alt="Wizard’s Malware Reveal" src="https://github.com/user-attachments/assets/0375229c-2e68-433d-a7a6-d9b6773d9752" />
</p>

> "Nature loves to hide." — Heraclitus

Who would have thought that the words of an ancient Greek philosopher, spoken nearly 2,500 years ago, would still be relevant in the world of cybersecurity?

One of the fundamental principles of a good magician is misdirection. Malware authors — or, in this case, the fellas selling subscriptions to their crypters with promises of bypassing security checks — seem to have mastered this art as well. Their trick is simple: make simple things look complicated. In reality, however, the real challenge lies in cutting through all the noise and uncovering the truth.

I'm glad to present this analysis of a Golang crypter output (or *the crypt*, as our russian-speaking black-hat lads like to call it). Throughout this article, I'll walk you through the features, structure, and inner workings of this PE dropper sample.

# Table of Contents

- [A Few Words About the Sample](README.md#a-few-words-about-the-sample)
- [The Overlay That Does Absolutely Nothing](README.md#the-overlay-that-does-absolutely-nothing)
  - [1. To make scanning more inconvenient](README.md#1-to-make-scanning-more-inconvenient)
  - [2. To make cleanup less straightforward](README.md#2-to-make-cleanup-less-straightforward)
  - [3. To mislead analysts](README.md#3-to-mislead-analysts)
  - [4. To give every copy a different hash](README.md#4-to-give-every-copy-a-different-hash)
  - [5. To create an illusion of legitimacy](README.md#5-to-create-an-illusion-of-legitimacy)
- [Let's Get to the Real Business](README.md#lets-get-to-the-real-business)
  - [Extracting the Payload — The Actual Treasure](README.md#extracting-the-payload--the-actual-treasure)
- [Payload extraction](README.md#payload-extraction)
  - [Dynamically Extracting the Payload](README.md#dynamically-extracting-the-payload)
    - [1. Start FakeNet-NG](README.md#1-start-fakenet-ng)
    - [2. Configure Process Monitor](README.md#2-configure-process-monitor)
    - [3. Set up Frida hooks](README.md#3-set-up-frida-hooks)
    - [4. Execute the sample and collect the results](README.md#4-execute-the-sample-and-collect-the-results)
    - [5. Analyzing the Frida Output](README.md#5-analyzing-the-frida-output)
    - [6. Network Traffic Analysis](README.md#6-network-traffic-analysis)
- [Static Payload Extraction](README.md#static-payload-extraction)
  - [Understanding the Decoder](README.md#understanding-the-decoder)
  - [Decryption Algorithm](README.md#decryption-algorithm)
  - [Reproducing the Decryption Offline](README.md#reproducing-the-decryption-offline)
  - [Comparing the extracted payloads](README.md#comparing-the-extracted-payloads)
- [Indicators of compromise](README.md#indicators-of-compromise)
  - [Files](README.md#files)
  - [Code-signing certificate (self-signed)](README.md#code-signing-certificate-self-signed)
  - [Stub structure](README.md#stub-structure)
  - [Payload (decrypted PE)](README.md#payload-decrypted-pe)
  - [Host indicators (run time)](README.md#host-indicators-run-time)
  - [Network indicators](README.md#network-indicators)
- [Final thoughts](README.md#final-thoughts)

## A Few Words About the Sample

I was bored and decided to look for something interesting to take apart. That's how this little specimen ended up on my analysis bench. The sample was downloaded from [MalwareBazaar](https://bazaar.abuse.ch/sample/b6497f8b9ea7bd76b41d9cdeda25969c35d4cff9274560f49d129dc3e94767a9/).

**SHA256:**

```text
b6497f8b9ea7bd76b41d9cdeda25969c35d4cff9274560f49d129dc3e94767a9
```

According to the uploader's description, the sample is supposedly Vidar Stealer itself. Well, that's an assumption worth questioning.

Technically, what we have here is a PE loader written in Golang. Its primary purpose is to decode an embedded payload and execute it directly in memory without touching the disk.

During dynamic analysis, the sample exhibited behaviour and IOCs consistent with Vidar Stealer. However, there's a catch: I haven't analysed the actual payload yet, and its internals remain outside the scope of this research. Therefore, I can't conclusively confirm whether the embedded payload is indeed Vidar Stealer.

For now, let's focus on what we actually have in front of us: a Golang PE loader/crypter stub, its structure, and the tricks it uses to make a relatively straightforward task look much more complicated than it really is.

## The Overlay That Does Absolutely Nothing

<p align="center">
<img width="845" height="563" alt="Screenshot_272" src="https://github.com/user-attachments/assets/43d3fa2a-bed9-4923-a701-7e9d78e74490" />
</p>

Have a look at the screenshot. At first glance, everything seems pretty normal. Low entropy across the PE sections, all the expected sections are present, nothing particularly suspicious. Except for one little detail: almost 8 bits per byte in the region that Detect It Easy (DiE) identifies as an overlay.

My first thought was: *"Yeah... that's probably the encrypted payload, wrapped in some fancy encryption scheme."* Naturally, I went straight for the scalpel, ready to decapitate this part of the program.

But after some research and a deeper dive into the bytes, things started to make sense.

What does this mysterious overlay do when the program executes?

**Absolutely nothing.**

At this point, you probably think I've been f4king around. But bear with me: this overlay actually serves a purpose. Remember, we're dealing with the output of crypter software, and its developers apparently have a few tricks up their sleeves.

The actual Golang program occupies approximately 7 MiB. Everything beyond that is data not described by the PE section table, totalling roughly 89 MiB and split into three distinct parts:

1. **1 MiB of zero bytes.** A nice, empty space to get things started.
2. **The Authenticode certificate table.** It contains a self-signed certificate issued to *"Granite Systems Systems"*, accompanied by a timestamp from DigiCert dated 2026-12-17.
3. **88 MiB of random data.** Its entropy is 7.999998 bits per byte, which is about as close to pure randomness as you can get.

<p align="center">
<img width="928" height="792" alt="Screenshot_274" src="https://github.com/user-attachments/assets/484f2956-b18f-49aa-84c6-78be6a9e2741" />
</p>

<p align="center">
<img width="902" height="684" alt="Screenshot_276" src="https://github.com/user-attachments/assets/406ad7d4-7048-4b56-95ab-016ce0e654a9" />
</p>

Now that we know what this overlay actually contains, let's get to the more interesting question: **why the hell is it even there?**

I can think of several possible reasons.

### 1. To make scanning more inconvenient

A larger file means more data to process. Some security services impose relatively strict upload limits, and large files can cause performance issues or scanning timeouts. Although 89 MiB is still within VirusTotal's documented upload limit, this kind of padding can certainly make life less convenient for automated analysis infrastructure.

### 2. To make cleanup less straightforward

Zero padding compresses to practically nothing and is easy to recognise and remove. Random data, on the other hand, cannot be compressed effectively and doesn't look like ordinary padding.

It won't stop a competent analyst from removing it, but it can make naive file-cleanup and normalisation routines less straightforward.

### 3. To mislead analysts

Damn, I fell for this one myself.

As I mentioned earlier, my first assumption was that this overlay contained an encrypted payload. With almost 8 bits of entropy per byte, that seemed like a reasonable starting point.

But nope. The actual payload is hiding somewhere else, inside the `.rdata` section. We'll get to that a little later.

### 4. To give every copy a different hash

Here's where things get more interesting.

Since the random data is appended beyond the last PE section, it can be modified without necessarily invalidating the existing Authenticode signature. This means the crypter distributor can generate a different SHA256 hash for every copy simply by appending a fresh batch of random bytes.

No need to rebuild the executable. No need to sign it again. Just generate a new random tail and you're good to go.

### 5. To create an illusion of legitimacy

And finally, the certificate.

A self-signed certificate with a timestamp from DigiCert gives the file the appearance of a properly signed executable. It might look reassuring at first glance, especially to someone who doesn't bother checking the certificate chain.

*"Hey, look at me! I'm definitely legitimate software. I certainly don't steal your data!"*

Well, not so fast, lad.

A self-signed certificate doesn't establish publisher trust. The presence of a timestamp doesn't magically turn it into a trusted publisher either.

**And that's the beauty of misdirection: sometimes the most suspicious-looking part of a malware sample is there to distract you from the part that actually matters.**

## Let's Get to the Real Business

Interesting things we've got here so far.

The developer of this PE loader dealt us a pretty shitty hand — the kind you'd normally want to throw away immediately. But as more cards hit the table, things start looking a little different, and you begin to see an opportunity.

So, let's continue this journey and get to the main functionality, without drowning in unnecessary junk code, shall we?

### Extracting the Payload — The Actual Treasure

In general, the loader unpacks an embedded executable directly in memory, manually maps it into the current process's virtual address space, and manipulates internal Windows execution structures before transferring control to the payload. That's it.

Execution begins by querying the current process command line through dynamically resolved Windows APIs and deobfuscating an embedded payload of approximately 695 KB stored inside the binary.

The decryption routine consists of two stages. First, it applies a stream cipher driven by a Linear Congruential Generator (LCG), using the constants `0x41C64E6D` and `0x3039`, commonly associated with the Microsoft Visual C runtime. This operation decrypts the raw payload bytes. The second stage reverses a Fisher-Yates shuffle, using a separate Numerical Recipes LCG seeded with the multiplier `0x19660D` and increment `0x3C6EF35F`, restoring the original byte order and, consequently, the PE structure.

Once decrypted, the loader validates the DOS (`MZ`) and PE signatures, allocates a `PAGE_EXECUTE_READWRITE` memory region corresponding to the image's `SizeOfImage`, and manually maps the PE headers and individual sections to their respective virtual addresses.

Before transferring execution to the payload, the loader performs extensive PEB and loader-structure manipulation to make the manually mapped image appear more like a conventionally loaded executable and support its execution requirements.

It overwrites `PEB.ImageBaseAddress` with the newly allocated image base and modifies `RTL_USER_PROCESS_PARAMETERS` to spoof both `ImagePathName` and `CommandLine` in memory.

TLS initialization requires additional work. The loader scans the `.text` section of `ntdll.dll` for internal loader routines and temporarily modifies fields of the primary executable's `LDR_DATA_TABLE_ENTRY`, including `DllBase`, `EntryPoint`, and `SizeOfImage`, redirecting them to the manually mapped payload. It also initializes the required TLS-related structures and invokes the payload's TLS callbacks with `DLL_PROCESS_ATTACH` before restoring the original loader entry.

Finally, the loader registers its exception-handling and instrumentation-related structures and transfers execution to the payload's `AddressOfEntryPoint` through `syscall.SyscallN`.

And that's the interesting part: what initially looked like a complicated collection of obfuscation routines, loader tricks, and Windows internals ultimately serves one purpose — getting the concealed executable into memory and executing it without relying on the conventional Windows image-loading mechanism.

But let's be honest: what is the most important part of all this analysis?

As you might probably think, I'm just trying to mog the developers behind this crypter, show them who the real cybersecurity genius is, and demonstrate my incredible skills in AI prompting, vibe coding, and copy-pasting?!

Of course not, my candy bars. <3

The most important part is extracting the payload itself. After all, we're dealing with a crypter, a PE loader. Understanding how the loader works is interesting, but recovering the executable it was designed to conceal is the real prize.

## Payload extraction

There are two ways to approach this: statically and dynamically. I'll cover both.

Let's start with the easier and arguably funnier one — dynamic analysis. Although, low-key, it can be considerably more dangerous.

Imagine playing Russian roulette. It's thrilling, dangerous, and potentially mind-blowing. But why use your own head when you can use a mannequin instead?

The same principle applies to dynamic malware analysis. **Never execute suspicious malware on your primary machine.** Instead, detonate it inside an isolated virtual machine (VM). It's highly recommended to use a dedicated analysis environment with snapshots, restricted network access, and a way to revert the system to its clean state.

Now, let's get to the actual process.

To perform dynamic malware analysis, you need to:

1. Extract the sample from its archive.
2. Prepare your monitoring tools.
3. Execute the sample and observe its behavior.

Simple enough, isn't it?

Well, not quite. The most important part isn't executing the malware. It's capturing everything that happens while it's running.

You want to monitor as much of its activity as possible, including:

- **Process activity:** process creation, termination, parent-child relationships, command-line arguments, and injected processes.
- **Filesystem activity:** files created, modified, deleted, or dropped by the malware.
- **Registry activity:** newly created or modified keys and values, especially those associated with persistence.
- **Network activity:** DNS queries, HTTP/HTTPS requests, TCP/UDP connections, contacted IP addresses, and downloaded files.
- **System activity:** services, scheduled tasks, mutexes, loaded modules, and other changes to the operating system.

Remember that malware doesn't necessarily reveal its entire functionality immediately. Some samples delay execution, check whether they're running inside a virtual machine, wait for user interaction, or require communication with their command-and-control infrastructure.

That's why preparation and monitoring are just as important as detonating the sample itself.

**The golden rule: don't just run malware. Make sure you know what it did, when it did it, and where to find the evidence.**

### Dynamically Extracting the Payload

For dynamically obtaining the payload, I used three tools: **Frida**, **FakeNet-NG**, and **Process Monitor (Procmon)**.

Each tool has its own purpose:

- **FakeNet-NG:** Simulates network services, intercepts network requests, and captures traffic generated by the malware.
- **Process Monitor:** Monitors filesystem activity, including file creation, access, and read operations.
- **Frida:** Hooks selected Windows API functions to monitor memory allocations, file access, network requests, and, most importantly, identify and dump the manually mapped payload.

Let's configure everything step by step.

#### 1. Start FakeNet-NG

First, launch FakeNet-NG inside your analysis VM. It will start simulating network services and intercepting network communications generated by the malware.

This is particularly useful when the sample attempts to contact its C2 infrastructure or download additional components. Instead of allowing uncontrolled external communication, FakeNet provides a controlled environment in which we can observe the malware's network activity.

#### 2. Configure Process Monitor

Next, launch Procmon and configure filters to reduce the amount of irrelevant system activity.

For this particular sample, I used the following filters:

| Column | Condition | Value | Action |
|---|---|---|---|
| Process Name | is | `sample.exe` | Include |
| Operation | is | `CreateFile` | Include |
| Operation | is | `ReadFile` | Include |

Replace `sample.exe` with the actual executable name.

The idea is to identify whether the malware accesses its own executable, reads additional files, or interacts with other files during execution.

One important detail: `CreateFile` doesn't necessarily mean that a file was created. Windows also uses this operation when opening existing files. Check the Result and Detail columns to understand what actually happened.

#### 3. Set up Frida hooks

Now comes the interesting part.

I used Frida to intercept several Windows API functions and monitor the loader's behavior. The script focuses on four areas:

1. **Memory allocations:** Monitors `VirtualAlloc` calls and identifies allocations with executable memory protections.
2. **File operations:** Monitors `CreateFileW` and `ReadFile` to identify access to the original executable and potentially embedded payload data.
3. **PE mapping:** Hooks `RtlAddFunctionTable`, which provides an opportunity to identify the manually mapped image and dump it directly from memory.
4. **Network communications:** Hooks selected WinHTTP functions to observe connection parameters, HTTP requests, headers, and outgoing request bodies.

The most interesting part is the third hook.

On 64-bit Windows, manually mapped PE images containing exception-handling metadata may require registration of their runtime function table through `RtlAddFunctionTable`.

The function receives three arguments:

- `FunctionTable` — pointer to the runtime function table.
- `EntryCount` — number of entries in the table.
- `BaseAddress` — base address associated with the mapped image.

By inspecting the third argument, we can check whether it points to a valid PE image. If the DOS signature is present, the script reads `e_lfanew`, obtains `SizeOfImage` and `AddressOfEntryPoint`, and dumps the corresponding memory region.

This gives us an opportunity to recover the payload after the loader has decrypted and mapped it, without having to reproduce the decryption algorithm manually.

Here is the Frida script I used:

```javascript
const main = Process.enumerateModules()[0];

const OUT = main.path.substring(0, main.path.lastIndexOf('\\') + 1);
const proc = main.name.replace(/\.exe$/i, '');

const kb = Process.getModuleByName('kernelbase.dll');
const nt = Process.getModuleByName('ntdll.dll');

let dumps = 0;

function log(msg) {
    console.log(`[${new Date().toISOString().substring(11, 23)}] ${msg}`);
}

// 1) Executable memory allocations
Interceptor.attach(kb.getExportByName('VirtualAlloc'), {
    onEnter(a) {
        this.size = a[1];
        this.prot = a[3].toUInt32();
    },
    onLeave(r) {
        if (this.prot & 0xF0)
            log(`VirtualAlloc size=${this.size} prot=0x${this.prot.toString(16)} -> ${r}`);
    }
});

// 2) File access
Interceptor.attach(kb.getExportByName('CreateFileW'), {
    onEnter(a) {
        try {
            log(`CreateFileW ${a[0].readUtf16String()}`);
        } catch (e) {}
    }
});

Interceptor.attach(kb.getExportByName('ReadFile'), {
    onEnter(a) {
        const n = a[2].toUInt32();
        if (n >= 0x1000)
            log(`ReadFile handle=${a[0]} len=0x${n.toString(16)}`);
    }
});

// 3) Payload mapping detection and dumping
// RtlAddFunctionTable(FunctionTable, EntryCount, BaseAddress)

Interceptor.attach(nt.getExportByName('RtlAddFunctionTable'), {
    onEnter(a) {
        const base = a[2];

        log(`RtlAddFunctionTable table=${a[0]} entries=${a[1].toUInt32()} base=${base}`);

        try {
            if (base.readU16() !== 0x5a4d) {
                log('No MZ at base (headers erased?) - dump the process with pe-sieve');
                return;
            }

            const nth = base.add(base.add(0x3c).readU32());
            const size = nth.add(0x50).readU32();
            const ep = nth.add(0x28).readU32();

            const name = `${OUT}payload_${proc}_${base}_${dumps++}.bin`;

            const f = new File(name, 'wb');
            f.write(base.readByteArray(size));
            f.close();

            log(`Dumped 0x${size.toString(16)} bytes to ${name} (entry point ${base.add(ep)})`);

        } catch (e) {
            log(`Dump failed: ${e}`);
        }
    }
});

// 4) WinHTTP monitoring

function body(ptr, n) {
    if (ptr.isNull() || n <= 0) return '';

    try {
        return JSON.stringify(ptr.readUtf8String(Math.min(n, 2048)));
    } catch (e) {
        return '\n' + hexdump(ptr, {
            length: Math.min(n, 256),
            header: false
        });
    }
}

let winhttpHooked = false;

function hookWinHttp() {
    const m = Process.findModuleByName('winhttp.dll');

    if (!m || winhttpHooked) return;

    winhttpHooked = true;

    Interceptor.attach(m.getExportByName('WinHttpConnect'), {
        onEnter(a) {
            log(`WinHttpConnect ${a[1].readUtf16String()}:${a[2].toUInt32() & 0xffff}`);
        }
    });

    Interceptor.attach(m.getExportByName('WinHttpOpenRequest'), {
        onEnter(a) {
            log(`WinHttpOpenRequest ${a[1].isNull() ? 'GET' : a[1].readUtf16String()} ${a[2].isNull() ? '/' : a[2].readUtf16String()}`);
        }
    });

    Interceptor.attach(m.getExportByName('WinHttpSendRequest'), {
        onEnter(a) {
            const hdr = a[1].isNull() ? '' : a[1].readUtf16String();
            const n = a[4].toUInt32();

            log(`WinHttpSendRequest headers=${JSON.stringify(hdr)} body_len=${n} total=${a[5].toUInt32()}`);

            if (n > 0)
                log('Body: ' + body(a[3], n));
        }
    });

    Interceptor.attach(m.getExportByName('WinHttpWriteData'), {
        onEnter(a) {
            const n = a[2].toUInt32();

            log(`WinHttpWriteData len=${n}`);
            log('Data: ' + body(a[1], n));
        }
    });

    log('winhttp.dll hooked');
}

// Hook WinHTTP immediately after it loads.
// Keep a timer as a fallback in case it is already loaded.

Interceptor.attach(kb.getExportByName('LoadLibraryExW'), {
    onLeave() {
        if (!winhttpHooked)
            hookWinHttp();
    }
});

const wh = setInterval(() => {
    hookWinHttp();

    if (winhttpHooked)
        clearInterval(wh);
}, 20);

log(`Hooks installed in ${proc}, dumps go to ${OUT}`);
```

#### 4. Execute the sample and collect the results

Once everything is configured:

1. Start FakeNet-NG.
2. Start Procmon with the configured filters.
3. Launch the malware under Frida with the script loaded.
4. Observe the intercepted API calls and network activity.
5. Check whether the loader registers its runtime function table.
6. If the hook identifies a valid mapped PE, inspect the resulting dump.

At this point, we have several sources of evidence that can be correlated to reconstruct the loader's behavior and, hopefully, recover the actual payload.

And that's what we're after!

#### 5. Analyzing the Frida Output

After configuring the tools and detonating the sample, let's take a look at the Frida output.

The first interesting message confirms that our hooks were successfully installed:

```text
[15:37:54.818] hooks installed in b6497f8b9ea7bd76b41d9cdeda25969c35d4cff9274560f49d129dc3e94767a9, dumps go to C:\Users\admin\Desktop\work\malwarebazaar\stealer\
```

Shortly afterward, we can observe an executable memory allocation:

```text
[15:37:54.892] VirtualAlloc size=0xef000 prot=0x40 -> 0x148670000
```

The protection value `0x40` corresponds to `PAGE_EXECUTE_READWRITE`. In other words, the process allocated a memory region that can be read, written, and executed.

A few milliseconds later, our `RtlAddFunctionTable` hook was triggered:

```text
[15:37:54.895] RtlAddFunctionTable table=0x148759000 entries=1926 base=0x148670000
```

Notice that the registered image base matches the address returned by `VirtualAlloc`. This is a strong indication that we've identified the manually mapped image.

And the best part:

```text
[15:37:54.898] dumped 0xef000 bytes to C:\Users\admin\Desktop\work\malwarebazaar\stealer\payload_b6497f8b9ea7bd76b41d9cdeda25969c35d4cff9274560f49d129dc3e94767a9_0x148670000_0.bin (entry point 0x1486d9a78)
```

We've successfully dumped the payload from memory. However, there is one small inconvenience: what we currently have is a raw memory image (`.bin`), not a conventional PE executable.

Why? Because Windows loads PE files differently from how they are represented on disk.

When an executable is mapped into memory, its sections are placed at their respective virtual addresses (`VirtualAddress`), rather than their original file offsets (`PointerToRawData`). Consequently, simply renaming the `.bin` file to `.exe` won't do the trick.

Fortunately, we already have everything needed to reconstruct the original PE layout.

The AI kindly wrote a small Python script that parses the PE headers, retrieves the section information, and rebuilds the file using the original raw offsets and sizes.

The script performs the following operations:

1. Validates the DOS (`MZ`) and PE signatures.
2. Reads the PE headers and determines whether the image is PE32 or PE32+.
3. Extracts the section table and relevant section properties.
4. Allocates an output buffer using the original header and section layout.
5. Copies the PE headers and reconstructs individual sections using their virtual addresses as source offsets and original raw offsets as destinations.
6. Updates the optional header's `ImageBase` to match the actual memory allocation address, if provided.

Here is the reconstruction script:

```python
import re
import struct
import sys


def main():
    src, dst = sys.argv[1], sys.argv[2]
    base = int(sys.argv[3], 16) if len(sys.argv) > 3 else None

    if base is None:
        m = re.search(r'_0x([0-9a-fA-F]+)_', src)
        base = int(m.group(1), 16) if m else None

    img = open(src, 'rb').read()

    if img[:2] != b'MZ':
        sys.exit('no MZ header: headers were erased, use pe-sieve instead')

    e = struct.unpack_from('<I', img, 0x3c)[0]

    if img[e:e + 4] != b'PE\0\0':
        sys.exit('no PE signature')

    nsec = struct.unpack_from('<H', img, e + 6)[0]
    optsz = struct.unpack_from('<H', img, e + 20)[0]
    opt = e + 24

    magic = struct.unpack_from('<H', img, opt)[0]
    is64 = magic == 0x20b

    ep = struct.unpack_from('<I', img, opt + 16)[0]
    hdr_size = struct.unpack_from('<I', img, opt + 60)[0]

    old_base = struct.unpack_from(
        '<Q' if is64 else '<I',
        img,
        opt + 24
    )[0]

    secs, end = [], hdr_size

    print(
        f'PE{"32+" if is64 else "32"} '
        f'ImageBase in header {old_base:#x} '
        f'entry RVA {ep:#x}'
    )

    print(f'{"name":8} {"VA":>8} {"VSize":>8} {"RawPtr":>8} {"RawSize":>8}')

    for i in range(nsec):
        o = opt + optsz + 40 * i

        name = img[o:o + 8].rstrip(b'\0').decode(errors='replace')

        vsz, va, rsz, raw = struct.unpack_from('<IIII', img, o + 8)

        secs.append((name, va, vsz, raw, rsz))
        end = max(end, raw + rsz)

        print(f'{name:8} {va:8x} {vsz:8x} {raw:8x} {rsz:8x}')

    print(
        f'end of last section on disk: {end:#x} '
        f'(data appended to the file would start here)'
    )

    out = bytearray(end)
    out[:hdr_size] = img[:hdr_size]

    for name, va, vsz, raw, rsz in secs:
        if rsz:
            chunk = img[va:va + rsz]
            out[raw:raw + len(chunk)] = chunk

    if base is not None:
        struct.pack_into(
            '<Q' if is64 else '<I',
            out,
            opt + 24,
            base
        )

        print(f'ImageBase set to {base:#x} -> entry point at {base + ep:#x}')

    open(dst, 'wb').write(out)

    print(f'wrote {dst} ({len(out)} bytes)')


if __name__ == '__main__':
    main()
```

To use it:

```powershell
python reconstruct.py payload.bin payload.exe
```

Alternatively, provide the actual image base explicitly:

```powershell
python reconstruct.py payload.bin payload.exe 0x148670000
```

**Payload successfully dumped!**

We recovered `0xEF000` bytes (approximately 956 KB) directly from the process memory. The entry point was located at `0x1486D9A78`, corresponding to RVA `0x69A78` relative to the mapped image base.

Now that we have the payload, let's take a closer look at the network activity.

#### 6. Network Traffic Analysis

Our WinHTTP hooks also captured several interesting requests.

The first communication was directed to:

```text
172.235.164.187:443
POST /gate
```

The request contained a multipart/form-data body with three fields:

| Field | Value |
|---|---|
| `build_id` | `db4d875902e94b6304cafb7569445d0e` |
| `format` | `json` |
| `hwid` | `45EE2E5CF565F4C706E1-ed1e1acb-26e6-7F1A041` |

The presence of a build identifier and a hardware identifier suggests that the malware is identifying the infected system and associating it with a particular build or campaign.

Things get more interesting when we look at the subsequent requests.

The sample also contacted:

```text
telegram.me:443
GET /kg03rs
```

Followed by:

```text
telegram.me:443
POST /kg03rs/gate
```

And finally:

```text
steamcommunity.com:443
GET /profiles/76561198589331741
```

Followed by another POST request:

```text
steamcommunity.com:443
POST /profiles/76561198589331741/gate
```

Notice the recurring `/gate` endpoint and the identical request body containing the same `build_id`, `format`, and `hwid` values.

This is particularly interesting because Telegram and Steam are legitimate services that can be abused as communication channels or infrastructure components by malware operators.

The use of Telegram-related infrastructure, Steam profile references, and the observed registration-style requests resembles communication patterns associated with information stealers, including Vidar-like malware.

## Static Payload Extraction

So far, we've recovered the payload dynamically by observing the loader during execution. But there is another way to achieve the same result: static extraction.

Instead of executing the malware and waiting for it to decrypt its embedded payload, we can reverse-engineer the decoder and reproduce its logic independently.

For this approach, let's take a closer look at `main.tQlWEGDNWsNOx`.

This function is the payload decoder. `main.main` calls it without arguments, and it returns the decrypted payload as a byte slice.

The function initially looks unnecessarily complicated. Out of its 10,766 instructions, only 105 perform actual work. The remaining instructions consist of 17 repetitions of essentially the same 125-line junk block. Once this junk is removed, the actual decoding routine becomes considerably easier to understand.

Below is the simplified scheme of the function.

<p align="center">
<img width="2720" height="2240" alt="tQlWEGDNWsNOx_decoder_scheme" src="https://github.com/user-attachments/assets/91989f34-1c63-4d25-9f8e-5fd90ff1c10b" />
</p>

### Understanding the Decoder

The first interesting thing is the unusually large stack frame: `0xACAD0` bytes, approximately 691 KB. This is necessary because the entire encrypted payload is constructed as a local stack variable.

Since this exceeds the initial goroutine stack allocation, Go invokes `runtime.morestack` to grow the stack before executing the function body.

**Reconstructing the encrypted buffer**

The encrypted array is assembled on the stack in two parts.

The first eight bytes are embedded directly in the machine code as an immediate value:

```asm
MOVQ $0x870b076061253c37, ...
```

Because x86-64 uses little-endian byte ordering, this produces the following sequence:

```text
37 3C 25 61 60 07 0B 87
```

These bytes are written to `SP+0xD50`.

The remaining data is copied using `REP MOVSQ`, which transfers `0x153C4` qwords (`0xA9E20` bytes) from `.rdata`, starting at VA `0x9276E8`, to `SP+0xD58`.

Interestingly, `go tool objdump` identifies the source as `runtime.findfunctab+15400`. This happens because the embedded data has no dedicated symbol of its own.

The complete encrypted buffer therefore has the following structure:

| Component | Size |
|---|---:|
| Immediate value embedded in code | 8 bytes |
| Data copied from `.rdata` | `0xA9E20` bytes |
| **Total** | **`0xA9E28` bytes** |

This also explains why searching the executable for the complete encrypted buffer doesn't work: its first eight bytes and the remaining data are stored in different locations.

### Decryption Algorithm

The actual decryption consists of two stages driven by separate 32-bit Linear Congruential Generators (LCGs).

**Stage 1: Stream decryption**

First, the function allocates a new buffer of `0xA9E28` bytes and initializes an LCG with the seed `0x58FE6495`.

The generator uses the following recurrence:

\[
s_{n+1}=(s_n \times 0x41C64E6D+0x3039)\bmod 2^{32}
\]

These are constants commonly associated with the Microsoft Visual C runtime's `rand()` implementation.

For each byte, the generator advances its state and extracts the most significant byte:

\[
k_i=(s_{i+1}\gg24)\ \&\ 0xFF
\]

The resulting key byte is subtracted from the corresponding encrypted byte:

\[
D_i=(E_i-k_i)\bmod256
\]

This produces the first intermediate buffer.

An important detail is that the keystream is indexed by the original encrypted byte position, not by its eventual position after the permutation stage.

**Stage 2: Reversing the Fisher-Yates shuffle**

The second stage restores the original byte ordering.

The function initializes an array of `0xA9E28` integers containing sequential indices from `0` to `N-1`.

It then performs a backward Fisher-Yates shuffle, iterating from `N-1` down to `1`.

This time, the LCG is initialized with `0xBC9DF643` (equivalent to `-0x436209BD` in the disassembly) and uses the Numerical Recipes constants:

\[
s_{n+1}=(s_n\times0x19660D+0x3C6EF35F)\bmod2^{32}
\]

For each iteration, the swap index is calculated as:

\[
j=(s_{n+1}\gg16)\bmod(i+1)
\]

The values at positions `i` and `j` are then exchanged.

The short conditional branch comparing the divisor with `-1` is simply a compiler-generated guard for signed division. Under normal execution, it is never taken.

Once the permutation table has been generated, the function allocates a third buffer and scatters the intermediate bytes into their original positions:

\[
Output[perm[i]]=D_i
\]

This completes the decryption and restores the original byte ordering.

**Final result**

The function returns the resulting buffer sliced to `0xA9E25` bytes, with a capacity of `0xA9E28`.

The recovered data consists of:

- A PE payload occupying `0xA9E00` bytes.
- An additional 37-byte trailer that the loader doesn't use.

The final three bytes of the allocated buffer are discarded by the slice operation.

Apart from the stack-growth routine and two bounds-check panic paths, there is no additional meaningful functionality in this decoder.

### Reproducing the Decryption Offline

Now that we understand how the decoder works, reproducing it independently is relatively straightforward.

We simply need to mirror the two stages:

1. Reproduce the first LCG and subtract the generated keystream from the encrypted bytes.
2. Generate the Fisher-Yates permutation using the second LCG.
3. Scatter the intermediate bytes according to the generated permutation.
4. Remove the final three padding bytes.

And thanks to the almighty AI tools, I didn't even have to write the Python script myself. <3

Here is the offline decryption implementation:

```python
import struct
import sys

PAYLOAD_SIZE = 0xA9E28
RDATA_SIZE = PAYLOAD_SIZE - 8
OUTPUT_SIZE = 0xA9E25

HEADER_MAGIC = struct.pack("<Q", 0x870B076061253C37)


def decrypt_payload(enc_data: bytes) -> bytes:
    if len(enc_data) != PAYLOAD_SIZE:
        raise ValueError(
            f"Expected {PAYLOAD_SIZE:#x} bytes, got {len(enc_data):#x}"
        )

    # Stage 1: LCG stream subtraction (MSVC CRT-style constants)
    state1 = 0x58FE6495
    stage1 = bytearray(PAYLOAD_SIZE)

    for i in range(PAYLOAD_SIZE):
        state1 = (state1 * 0x41C64E6D + 0x3039) & 0xFFFFFFFF
        key_byte = (state1 >> 24) & 0xFF
        stage1[i] = (enc_data[i] - key_byte) & 0xFF

    # Stage 2: Fisher-Yates permutation (Numerical Recipes LCG)
    perm = list(range(PAYLOAD_SIZE))
    state2 = 0xBC9DF643  # -0x436209BD as uint32

    for i in range(PAYLOAD_SIZE - 1, 0, -1):
        state2 = (state2 * 0x19660D + 0x3C6EF35F) & 0xFFFFFFFF
        j = (state2 >> 16) % (i + 1)
        perm[i], perm[j] = perm[j], perm[i]

    # Restore original byte order and discard the final 3 bytes
    output = bytearray(PAYLOAD_SIZE)

    for i in range(PAYLOAD_SIZE):
        output[perm[i]] = stage1[i]

    return bytes(output[:OUTPUT_SIZE])


def validate_pe(data: bytes) -> bool:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False

    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]

    if pe_offset + 4 > len(data):
        return False

    return data[pe_offset:pe_offset + 4] == b"PE\x00\x00"


def main():
    if len(sys.argv) != 3:
        print(
            f"Usage: python {sys.argv[0]} "
            "<rdata_blob.bin> <output_payload.exe>"
        )
        sys.exit(1)

    rdata_path, out_path = sys.argv[1], sys.argv[2]

    with open(rdata_path, "rb") as f:
        rdata_blob = f.read()

    if len(rdata_blob) != RDATA_SIZE:
        sys.exit(
            f"Unexpected .rdata blob size: "
            f"expected {RDATA_SIZE:#x}, got {len(rdata_blob):#x}"
        )

    # The first 8 bytes are embedded in a MOVABS instruction.
    # The remaining bytes are extracted from .rdata.
    encrypted_blob = HEADER_MAGIC + rdata_blob

    decrypted_pe = decrypt_payload(encrypted_blob)

    if validate_pe(decrypted_pe):
        print("[+] Valid MZ and PE signatures found.")
    elif decrypted_pe[:2] == b"MZ":
        print("[!] MZ signature found, but PE signature validation failed.")
    else:
        print("[!] Output does not start with an MZ signature.")

    with open(out_path, "wb") as f:
        f.write(decrypted_pe)

    print(f"[+] Saved {len(decrypted_pe):,} bytes to {out_path}")


if __name__ == "__main__":
    main()
```

***Usage***

```powershell
python decrypt.py rdata_blob.bin payload.exe
```

The script takes the original loader executable and an extracted `.rdata` blob as input, reconstructs the complete encrypted buffer by prepending the eight-byte immediate value, and performs both decryption stages.

To obtain rdata blob, you need to extract the encrypted data from the loader's .rdata section. The quickest and most convenient way is to use IDA's built-in Python console and execute a small script.

Navigate to the beginning of the encrypted blob in IDA (0x9276E8 in this sample), make sure the cursor is positioned at the first byte, and run:

```python
import ida_bytes
import ida_kernwin

ea = ida_kernwin.get_screen_ea()
data = ida_bytes.get_bytes(ea, 0xA9E20)

if data is None or len(data) != 0xA9E20:
    raise RuntimeError("Failed to read the complete encrypted blob")

with open("rdata_blob.bin", "wb") as f:
    f.write(data)

print(f"Dumped {len(data)} bytes from 0x{ea:x} to rdata_blob.bin")
```

This extracts exactly 0xA9E20 bytes starting at the current cursor position and saves them as rdata_blob.bin.

The first eight bytes of the encrypted buffer are not part of this dump: they are embedded separately in a MOVABS instruction as an immediate value. The decryption script prepends those bytes (37 3C 25 61 60 07 0B 87) before processing the extracted blob.

And that's it. Feed the resulting file to the decryptor, and you should get your payload.

After decryption, it checks the DOS signature (`MZ`) and writes the recovered data to disk.

This gives us another way to obtain the concealed payload without executing the malware or relying on runtime instrumentation.

And that's the beauty of reverse engineering: once you understand what the code does, you don't necessarily need to run it to reproduce its behavior.

### Comparing the extracted payloads

One thing worth mentioning: if you try to compare the payloads extracted through static and dynamic analysis using their SHA256 hashes, you may find that they do not match. This is expected because the statically decrypted output is 37 bytes longer than the payload dumped during dynamic analysis.

The reason is simple: the decrypted buffer contains a 37-byte trailer located after the end of the actual PE image. The loader never reads or uses this trailing data. The actual PE occupies `0xA9E00` bytes (695,808 bytes), while the complete output of the decryption routine is `0xA9E25` bytes (695,845 bytes).

To verify that both extraction methods produced the same PE, compare the first 695,808 bytes of the statically decrypted file against the dynamically extracted payload. These bytes should be identical; only the 37-byte trailer is different in length.

In other words, the hash mismatch does not indicate a failed decryption. It is simply a consequence of comparing the complete static output with the PE image extracted from memory.

To verify use this commands:

```powershell
$static  = [IO.File]::ReadAllBytes(".\static_extraction.exe")
$dynamic = [IO.File]::ReadAllBytes(".\dynamic_extraction.exe")

$prefix = New-Object byte[] $dynamic.Length
[Array]::Copy($static, $prefix, $dynamic.Length)

$sha = [Security.Cryptography.SHA256]::Create()

"Static PE prefix: $(($sha.ComputeHash($prefix) | ForEach-Object { $_.ToString('x2') }) -join '')"
"Dynamic payload:  $((Get-FileHash .\payload.exe -Algorithm SHA256).Hash)"
```

# Indicators of compromise

## Files

| Indicator | Type | Description |
|---|---|---|
| `b6497f8b9ea7bd76b41d9cdeda25969c35d4cff9274560f49d129dc3e94767a9` | SHA-256 | Go crypter stub, as published on MalwareBazaar |
| `1daa16dc07d62b03bf880f7fc9b8c4f73b487d0fd7ecc82bf675a5b39b3ea24b` | SHA-256 | Payload PE, 695,808 bytes (memory dump converted to file layout) |
| `440167156a8a8f5f720a2a81ea2177d35aa621c18b8186bf43025dc2e26ca94e` | SHA-256 | Decrypted buffer, 695,845 bytes (payload PE + 37-byte trailer) |

## Code-signing certificate (self-signed)

| Field | Value |
|---|---|
| Subject / Issuer | `CN=Granite Systems Systems, O=Granite Systems Systems, C=US` |
| Serial | `15:83:fd:1a:20:bb:de:72:f3:cd:79:0a:f0:16:61:e5` |
| Validity | 2026-12-10 07:30:21 – 2027-12-17 07:30:21 UTC |
| Signing time | 2026-12-17 07:30:23 UTC |
| Purpose | Microsoft Individual Code Signing |
| Timestamp | DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1 |

## Stub structure

| Indicator | Value |
|---|---|
| Format | PE32+ (x64), Go |
| End of PE / start of overlay | `0x708200` |
| Overlay | 1 MiB of zeros → certificate at `0x808200` (`0x1FB8` bytes) → ~88 MiB of random data appended after signing |
| PE checksum | stored `0x008183EB`, calculated `0x06010A58` |
| Encrypted payload | first 8 bytes as immediate `0x870B076061253C37` in code, remaining `0xA9E20` bytes at VA `0x9276E8` (`.rdata`) |
| Decoder | `main.tQlWEGDNWsNOx`: LCG 1 seed `0x58FE6495` (×`0x41C64E6D` + `0x3039`), LCG 2 seed `0xBC9DF643` (×`0x19660D` + `0x3C6EF35F`), array `0xA9E28` bytes, output `0xA9E25` bytes |
| Strings | `Error during execution: %v`, `Weaving Draft Alignment Report` (decoy) |
| Junk-code markers | stack string `A-5\|B-3\|C-8`, `Refill Log Entry:`, `Strokes in group:`, `Running LCM:`, `Value and Sum:` |
| API names resolved at run time (`syscall.LazyProc`) | `VirtualAlloc`, `RtlAddFunctionTable`, `NtQueryInformationThread`, `GetCurrentThread`, `CreateActCtxW`, `ActivateActCtx`, `TlsAlloc`, `TlsSetValue`, `HeapAlloc`, `GetProcessHeap` |

## Payload (decrypted PE)

| Indicator | Value |
|---|---|
| Format | PE32+ (x64), sections `.text`, `.rdata`, `.data`, `.pdata`, no import table |
| ImageBase | `0x148670000`, relocations stripped (Characteristics `0x23`) |
| SizeOfImage | `0xEF000` |
| Entry point RVA | `0x69A78` |
| Exception table | 1926 entries |

## Host indicators (run time)

| Indicator | Description |
|---|---|
| Private RWX allocation of `0xEF000` bytes at `0x148670000` | Payload mapped in memory, never written to disk |
| `RtlAddFunctionTable` from a Go process, 1926 entries, base `0x148670000` | Payload exception table registered |
| `PEB.ImageBaseAddress` = `0x148670000` | Points to private memory with no matching entry in the loaded-module list |
| `ProcessParameters.ImagePathName` and `CommandLine` rewritten | Both set to the stub's own path in quotes |
| No reads of its own file | The overlay is not used at run time |

## Network indicators

| Indicator | Type | Description |
|---|---|---|
| `172.235.164[.]187:443` | IPv4 | C2, `POST /gate` |
| `hxxps://telegram[.]me/kg03rs` | URL | Dead-drop resolver (`GET`) |
| `hxxps://steamcommunity[.]com/profiles/76561198589331741` | URL | Dead-drop resolver (`GET`) |
| `/gate` | URI | Check-in path; in the sandbox it was also sent to the resolver hosts (`/kg03rs/gate`, `/profiles/76561198589331741/gate`) |
| `db4d875902e94b6304cafb7569445d0e` | build_id | Build identifier sent in every check-in |
| `multipart/form-data`, fields `build_id`, `format=json`, `hwid` | HTTP body | Check-in, 401 bytes |
| `----WebKitFormBoundary` + 16 characters `A`–`G` | Multipart boundary | Random per request |
| `Mozilla/5.0 (Windows NT 6.1; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/71.0.2270.126 Safari/537.36` | User-Agent | Requests to the C2 IP |
| `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0` | User-Agent | Requests to the resolver hosts |

Network traffic was recorded in FLARE-VM with FakeNet-NG answering all requests. The `POST <resolver>/gate` requests probably appear only because the simulated resolver pages contained no C2 address.

### Final thoughts

For now, that's it! I tried to shed some light on the most interesting parts of this analysis and explain how everything works under the hood.

This was an interesting challenge: reverse-engineering an encrypted payload protected by a custom-built crypter. Along the way, I gained a deeper understanding of security-check bypasses, custom packers, and their internals. More importantly, I got to tackle a new kind of challenge and add another piece of experience to my reverse-engineering journey.

I hope you enjoyed reading this article and found what you came here for!

Later, chooms! <3
