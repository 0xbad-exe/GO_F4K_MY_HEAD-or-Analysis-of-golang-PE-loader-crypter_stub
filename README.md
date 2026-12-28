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

## Dynamic Analysis

There are two ways to approach this: statically and dynamically. I'll cover both.

Let's start with the easier and arguably funnier one — dynamic analysis. Although, low-key, it can be considerably more dangerous.

Imagine playing Russian roulette. It's thrilling, dangerous, and potentially mind-blowing. But why use your own head when you can use a mannequin instead?

The same principle applies to dynamic malware analysis. **Never execute suspicious malware on your primary machine.** Instead, detonate it inside an isolated virtual machine (VM). It's highly recommended to use a dedicated analysis environment with snapshots, restricted network access, and a way to revert the system to its clean state.

Now, let's get to the actual process.

To perform dynamic malware analysis, you need to:

1. Extract the sample from its archive.
2. Transfer it into your analysis VM.
3. Prepare your monitoring tools.
4. Execute the sample and observe its behavior.

Simple enough, isn't it?

Well, not quite. The most important part isn't executing the malware. It's capturing everything that happens while it's running.

You want to monitor as much of its activity as possible, including:

- **Process activity:** process creation, termination, parent-child relationships, command-line arguments, and injected processes.
- **Filesystem activity:** files created, modified, deleted, or dropped by the malware.
- **Registry activity:** newly created or modified keys and values, especially those associated with persistence.
- **Network activity:** DNS queries, HTTP/HTTPS requests, TCP/UDP connections, contacted IP addresses, and downloaded files.
- **System activity:** services, scheduled tasks, mutexes, loaded modules, and other changes to the operating system.

Tools such as Process Monitor, Process Explorer, Regshot, Wireshark, and TCPView can help you collect and correlate this information.

Remember that malware doesn't necessarily reveal its entire functionality immediately. Some samples delay execution, check whether they're running inside a virtual machine, wait for user interaction, or require communication with their command-and-control infrastructure.

That's why preparation and monitoring are just as important as detonating the sample itself.

**The golden rule: don't just run malware. Make sure you know what it did, when it did it, and where to find the evidence.**
