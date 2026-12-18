# GO_F4K_MY_HEAD — Analysis of Golang PE Loader/Crypter Stub

> "Nature loves to hide." — Heraclitus

Who would have thought that the words of an ancient Greek philosopher, spoken nearly 2,500 years ago, would still be relevant in the world of cybersecurity?

One of the fundamental principles of a good magician is misdirection. Malware authors — or, in this case, the fellas selling subscriptions to their crypters with promises of bypassing security checks — seem to have mastered this art as well. Their trick is simple: make simple things look complicated. In reality, however, the real challenge lies in cutting through all the noise and uncovering the truth.

I'm glad to present this analysis of a Golang crypter output (or *the crypt*, as our Russian-speaking black-hat lads like to call it). Throughout this article, I'll walk you through the features, structure, and inner workings of this PE dropper sample.
