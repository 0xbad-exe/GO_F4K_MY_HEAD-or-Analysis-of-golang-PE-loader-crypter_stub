# GO_F4K_MY_HEAD — Analysis of Golang PE Loader/Crypter Stub

<p align="center">
<img width="1536" height="1024" alt="Wizard’s Malware Reveal" src="https://github.com/user-attachments/assets/0375229c-2e68-433d-a7a6-d9b6773d9752" />
</p>

> "Nature loves to hide." — Heraclitus

Who would have thought that the words of an ancient Greek philosopher, spoken nearly 2,500 years ago, would still be relevant in the world of cybersecurity?

One of the fundamental principles of a good magician is misdirection. Malware authors — or, in this case, the fellas selling subscriptions to their crypters with promises of bypassing security checks — seem to have mastered this art as well. Their trick is simple: make simple things look complicated. In reality, however, the real challenge lies in cutting through all the noise and uncovering the truth.

I'm glad to present this analysis of a Golang crypter output (or *the crypt*, as our russian-speaking black-hat lads like to call it). Throughout this article, I'll walk you through the features, structure, and inner workings of this PE dropper sample.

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

### The Behemoth Called `main_main`

Once upon a time, far, far away, in the dungeon of dust and bytes, there lived a crawling behemoth of a function called `main_main`.

Rumours had it that this beast contained billions of junk instructions, all carefully arranged to conceal its true nature. And believe me, you don't want to see that mess.

Fortunately, you don't have to.

For now, the most important thing you need to know is that `main_main` acts as the central orchestrator, calling the other functions responsible for the loader's functionality.

We'll leave the junk instructions to the dungeon crawlers and focus on what actually matters.

### `main.j3LCWKrttC` — Self-Pleasure (`main.self_pleasure`)

Let's start with the first function worth looking at: `main.j3LCWKrttC`, which I've decided to give the much more entertaining codename `self_pleasure`. So, from now on, we'll call it `main.self_pleasure`.

Here's what we have:

```go
func j3LCWKrttC() string {

    h, _ := syscall.LoadLibrary("kernel32.dll")

    p, _ := syscall.GetProcAddress(h, "GetModuleFileNameW")

    var buf [32768]uint16 // 64 KB, zeroed with REP STOSQ

    n, _, _ := syscall.SyscallN(
        p,
        0,
        uintptr(unsafe.Pointer(&buf[0])),
        32768,
    )

    if n == 0 { /* junk */ return "" }

    return syscall.UTF16ToString(buf[:n])
}
```

Despite the rather questionable name, this function is actually quite straightforward.

It dynamically resolves `GetModuleFileNameW` from `kernel32.dll` and calls it with a `NULL` module handle. In Windows API terms, this means we're asking for the full path of the executable associated with the current process.

A few things worth pointing out:

- `buf` is an array of 32,768 UTF-16 characters, giving us a 64 KiB buffer.
- `SyscallN` invokes the resolved API function directly.
- The first argument passed to `GetModuleFileNameW` is `0`, which tells Windows to return the path of the current executable.
- If the call fails, the function returns an empty string.
- Finally, `UTF16ToString` converts the returned UTF-16 characters into a regular Go string.

**So, what does it actually give us?**

The full path to the crypter stub currently running on the victim's machine.

And this is where things get a little more interesting.

`main.main` calls `self_pleasure` during startup, stores the returned path, and later passes it to another function called `wRl0JA5Toy4`.

That function uses the collected path to modify the process's image path and command-line information. In other words, the loader manipulates the process metadata so that the subsequently executed in-memory payload sees the identity of the original executable rather than the loader itself.

A rather useful little trick when you're trying to make one program pretend to be another.

We'll get to `wRl0JA5Toy4` later. For now, remember this path — it's going to play an important role in the next stages of the loader's execution.

### `main.wRl0JA5Toy4` — Claypot (`main.claypot`)

Remember the path we retrieved earlier with `self_pleasure`? Well, it's time to put it to some use.

I've named this function `claypot`, as it prepares the environment for planting the payload. Its job is to take the path returned by `main.self_pleasure` and write it into two fields of the current process's parameters: `ImagePathName` and `CommandLine`.

Both fields reside in the `RTL_USER_PROCESS_PARAMETERS` structure, which is referenced by the Process Environment Block (PEB).

After this function finishes its job, code reading these fields will see the crypter stub's path as the executable's identity, with the command line containing no additional arguments. This is particularly useful when the payload is executed in the context of the prepared process and expects to find its original executable identity.

Let's break down how this little piece of magic works.

**1. Finding the process parameters**

First, the function calls another obfuscated routine, `vILjTmjDw7Ldlp-sherlock`, which retrieves the current thread's TEB using `NtQueryInformationThread`.

From there, it follows two pointers:

- `TEB + 0x60` → PEB.
- `PEB + 0x20` → `ProcessParameters`.

If the resulting pointer is NULL, the function executes a junk block and returns without making any changes.

**2. Preparing the new command line**

Next, it constructs a new string using `runtime.concatstring3`.

The original executable path is concatenated with a double quote on each side, resulting in something like:

```text
"C:\...\stub.exe"
```

This is then converted into UTF-16 using `syscall.UTF16FromString`, which also appends the terminating NULL character.

**3. Allocating memory**

Now the function needs somewhere to put its freshly prepared string.

It calls the `whIDkj` wrapper, which resolves to `VirtualAlloc`, requesting a new memory region with:

- `MEM_COMMIT | MEM_RESERVE` (`0x3000`)
- `PAGE_READWRITE` (`0x04`)

The allocation size is calculated from the UTF-16 string length. If the allocation fails, another junk block is executed and the function returns.

Otherwise, a short loop copies the UTF-16 characters into the newly allocated buffer, one character at a time.

**4. Rewriting the process parameters**

Finally, we reach the interesting part.

The function modifies two `UNICODE_STRING` structures inside `RTL_USER_PROCESS_PARAMETERS`:

| Field | Offset (x64) | Modification |
|---|---:|---|
| `ImagePathName` | `+0x60` | Buffer points to the new allocation |
| `CommandLine` | `+0x70` | Buffer points to the same allocation |

For both structures, it updates:

- `Buffer` — pointer to the newly allocated UTF-16 string.
- `Length` — string length in bytes, excluding the terminating NULL.
- `MaximumLength` — allocated string length in bytes, including the terminating NULL.

Notice that both fields point to exactly the same memory allocation. The function doesn't create two separate strings; it simply makes both structures reference the same buffer.

And that's it. No sophisticated encryption, no complicated API gymnastics. Just a little manipulation of the process parameters to make the loader's identity look like the executable it wants the payload to believe it is.

### Reconstructed Go code

Below is my reconstruction of the function, staying as close as possible to the original implementation and observed behaviour:

```go
package main

import (
    "syscall"
    "unsafe"
)

// UNICODE_STRING on x64:
// Length and MaximumLength are measured in bytes.
// Followed by 4 bytes of padding and a buffer pointer.
type unicodeString struct {
    Length        uint16
    MaximumLength uint16
    _             uint32
    Buffer        uintptr
}

// wRl0JA5Toy4 makes the process's image path and command line
// point to the stub's own path.
func wRl0JA5Toy4(selfPath string) {

    teb := vILjTmjDw7Ldlp(0, 0, 0, 0)

    peb := *(*uintptr)(
        unsafe.Pointer(teb + 0x60),
    )

    params := *(*uintptr)(
        unsafe.Pointer(peb + 0x20),
    )

    if params == 0 {
        return
    }

    cmd := `"` + selfPath + `"`

    w, _ := syscall.UTF16FromString(cmd)

    n := len(w)

    mem, _ := whIDkj(
        0,
        uintptr(2*n+2),
        0x3000,
        0x04,
        0,
        0,
    )

    if mem == 0 {
        return
    }

    dst := (*[1 << 20]uint16)(
        unsafe.Pointer(mem),
    )

    for i := 0; i < n; i++ {
        dst[i] = w[i]
    }

    img := (*unicodeString)(
        unsafe.Pointer(params + 0x60),
    )

    img.Buffer = mem
    img.Length = uint16((n - 1) * 2)
    img.MaximumLength = uint16(n * 2)

    cl := (*unicodeString)(
        unsafe.Pointer(params + 0x70),
    )

    cl.Buffer = mem
    cl.Length = uint16((n - 1) * 2)
    cl.MaximumLength = uint16(n * 2)
}
```

The helper routines used by this function:

```go
func vILjTmjDw7Ldlp(
    a, b, c, d uintptr,
) uintptr

func whIDkj(
    addr, size uintptr,
    allocType, protect uint32,
    x int,
    y float64,
) (uintptr, error)
```

### `main.vILjTmjDw7Ldlp` — Sherlock (`main.sherlock`)

Time to introduce another little helper. I've named this one `sherlock`, and its job is pretty straightforward: find the address of the current thread's TEB (Thread Environment Block).

The TEB is a per-thread Windows structure that provides access to various pieces of thread-related information, including a pointer to the PEB (Process Environment Block).

Why does our loader need it?

As it turns out, quite a few things depend on it:

- `TEB + 0x60` gives us access to the PEB. This is used by `h4VSqBcQlY` and `wRl0JA5Toy4-claypot` to manipulate process-related information.
- `TEB + 0x58` contains the thread's TLS pointer, which is used by `yGQ2wCH` when preparing TLS for the payload.

This function is called from five locations: `main.main`, `h4VSqBcQlY`, `wRl0JA5Toy4-claypot`, and twice from `yGQ2wCH`.

**So, how does it actually retrieve the TEB?**

Normally, native Windows code can access the current thread's TEB directly through the `GS` segment register on x64:

```asm
mov rax, gs:[30h]
```

Go doesn't provide a straightforward way to insert inline assembly into ordinary Go functions, so the author takes a different route and asks Windows to do the job.

The function follows a simple sequence:

**1. Get the current thread handle**

It calls `GetCurrentThread` through the `qSCXCmI9Vh` LazyProc variable.

The API returns a pseudo-handle with the value `-2` (`0xFFFFFFFFFFFFFFFE` on x64), representing the current thread. No need to open a new handle or worry about closing it.

**2. Prepare the output structure**

Next, it allocates a 48-byte (`0x30`) `THREAD_BASIC_INFORMATION` structure.

This structure will receive information about the requested thread, including the address of its TEB.

**3. Ask Windows for the information**

The function calls `NtQueryInformationThread` through `gTaU9`, passing five arguments:

| Argument | Value | Purpose |
|---|---|---|
| ThreadHandle | Current thread pseudo-handle | Identifies the thread |
| ThreadInformationClass | `0` | `ThreadBasicInformation` |
| ThreadInformation | Pointer to the output structure | Receives the result |
| ThreadInformationLength | `0x30` | Structure size |
| ReturnLength | `NULL` | No returned length required |

Windows fills in the structure, and all that's left is to retrieve the `TebBaseAddress` field at offset `0x08`.

That's the entire trick.

**A small observation:** the function doesn't check anything. Neither the returned `NTSTATUS` nor the error value from `LazyProc.Call` is examined. If the query fails, the function simply returns whatever happens to be in `TebBaseAddress` — zero in the normal zero-initialised Go allocation case.

The callers don't perform any additional NULL checks either, meaning a failed query could result in an invalid memory access when they attempt to follow the TEB pointer.

### Reconstructed Go code

Here's my reconstruction of the function and its supporting structures:

```go
// THREAD_BASIC_INFORMATION on x64 (0x30 bytes)

type threadBasicInformation struct {
    ExitStatus     int32
    _              uint32
    TebBaseAddress uintptr    // +0x08
    ClientID       [2]uintptr // UniqueProcess, UniqueThread
    AffinityMask   uintptr
    Priority       int32
    BasePriority   int32
}

var (
    qSCXCmI9Vh = kernel32.NewProc("GetCurrentThread")
    gTaU9      = ntdll.NewProc("NtQueryInformationThread")
)

// All four arguments are zero at every observed call site
// and are never used. Most likely obfuscator-generated padding.

func vILjTmjDw7Ldlp(
    _, _, _, _ uintptr,
) uintptr {

    hThread, _, _ := qSCXCmI9Vh.Call()

    tbi := new(threadBasicInformation)

    gTaU9.Call(
        hThread,
        0,
        uintptr(unsafe.Pointer(tbi)),
        unsafe.Sizeof(*tbi),
        0,
    )

    return tbi.TebBaseAddress
}
```

Nothing particularly sophisticated here. Just a little Windows API detour to obtain a structure that could otherwise be accessed directly through the `GS` register.

And with `sherlock` doing the detective work, our loader now has access to the structures it needs to prepare the process for the payload.

### `main.h4VSqBcQlY` — PEB Image Base Patch

This function does one deceptively simple thing: it makes the process's PEB report the payload's base address as the image base of the current process.

It takes one meaningful argument — the base address of the mapped payload. The remaining arguments are always zero or false at the call site and appear to be nothing more than obfuscator padding.

The function retrieves the current thread's TEB using `vILjTmjDw7Ldlp` (`sherlock`), follows `TEB + 0x60` to reach the PEB, and overwrites `PEB.ImageBaseAddress` at offset `+0x10` with the supplied payload base.

No checks, no error handling, and no return value. Straight to the point.

Why does this matter?

`PEB.ImageBaseAddress` is the address Windows exposes as the main executable's image base. For example, `GetModuleHandle(NULL)` retrieves the current process's main module handle, which normally corresponds to this address. Code that uses that handle to locate its own PE headers, resources, or version information will therefore be directed to the payload rather than the original Go stub.

Without this patch, the payload would still see the Go stub's image base and could end up inspecting the wrong executable. By changing the field, the loader makes the payload's view of the process look a little more like that of a normally launched executable.

But there's a catch.

The patch only changes `PEB.ImageBaseAddress`. It does **not** update the loader's module list under `PEB.Ldr`. Consequently, the first entry in that list still describes the original Go stub, including its image base, path, and image size.

This leaves us with an inconsistency: `PEB.ImageBaseAddress` points to the mapped payload, while the loader's module list still identifies the Go stub as the process's main image. In a memory dump, this can be a useful clue — especially when the reported image base points into a private memory allocation that has no corresponding entry in the loader's module list.

In other words, the developer changed the sign on the front door but forgot to update the building directory.

```go
// h4VSqBcQlY makes the PEB report the payload as the process's main module.
//
// Only base is used; the other parameters are always zero or false
// (obfuscator padding).

func h4VSqBcQlY(base, _, _, _ uintptr, _ bool) {
    teb := vILjTmjDw7Ldlp(0, 0, 0, 0)

    peb := *(*uintptr)(unsafe.Pointer(teb + 0x60)) // TEB.ProcessEnvironmentBlock

    *(*uintptr)(unsafe.Pointer(peb + 0x10)) = base // PEB.ImageBaseAddress
}

// Call site in main.main:
//
// xwMFPQas = *(*uintptr)(unsafe.Pointer(
//     *(*uintptr)(unsafe.Pointer(
//         vILjTmjDw7Ldlp(0, 0, 0, 0) + 0x60,
//     )) + 0x10,
// ))
//
// h4VSqBcQlY(base, 0, 0, 0, false)
```

