# How Coleice works

A plain-language guide for people running a website. For every setting and
variable, see the [README](../README.md).

## What it is for

Automated programs (scrapers, credential stuffers, spam bots, AI crawlers)
can make up a large share of a site's traffic. Most of them are cheap: they
send requests as fast as they like and never run a browser.

Coleice sits inside nginx, in front of the parts of your site you choose,
and asks every new visitor to prove two things before it lets them in:

1. they are using a real web browser, and
2. they are willing to spend a little effort to get in.

A person notices a pause of a fraction of a second, once. A program that
wants thousands of pages has to pay that price over and over.

There is no puzzle to solve, no image to click, and nothing is sent to
anyone else's servers. Everything happens between the visitor's browser and
your own nginx.

## What a visitor sees

The first time they arrive, they briefly see a calm, grey page with a small
gate symbol, your site's name and the words "Verifying your browser". A
thin bar moves while their browser works. Then the page they asked for
loads, at the address they asked for.

After that they see nothing at all, until their pass expires (one hour by
default) or they move to a different network.

At the bottom of the page is a reference code. If someone ever writes to
you saying they were stuck, that code matches a line in your nginx logs.

If JavaScript is turned off, the page says so and asks them to turn it on.
If cookies are off, it says that instead. If the site keeps not seeing its
pass (say, a privacy extension strips the cookie), it stops after five tries
in a minute and says so; it never loops forever.

## What happens behind the scenes

### 1. No pass, so a challenge

When a request arrives without a valid pass, Coleice answers it with the
challenge page instead of your site. The page contains a **challenge**: a
small token with fresh random data, the time, and a signature made with your
site's secret key. Nobody can forge one, and nobody can guess one in
advance.

### 2. The browser proves it is a browser

The page's script first lays out a few invisible boxes (some floating, some
in a grid, one sized with a formula) and reports where they landed. A real
browser does this instantly. Tools that fetch pages without a real layout
engine cannot answer, or answer wrongly.

### 3. The browser does some work

The script then searches for a number that, mixed with the challenge and the
layout answers, produces a hash starting with a set number of zero bits.
There is no shortcut: the only way to find it is to try numbers one by one.

Each try is deliberately **memory-hungry** (2 MiB by default). That matters
because the people running bots have specialised hardware that is very good
at plain arithmetic but no better than a phone at shuffling memory around.
With memory-hungry work, a phone's browser and a bot farm's server pay
roughly the same per try, so the bot gains almost nothing by cheating.

On a typical desktop this takes about a tenth of a second, and under a
second on an older phone.

The work cannot be done ahead of time, because it depends on the challenge,
which only exists once your server has issued it. It also cannot be saved up:
a challenge has to be answered within two minutes.

### 4. The pass

The browser sends its answer to Coleice. Coleice checks:

- the challenge really came from this site and is less than two minutes old,
- the answer is correct,
- the layout answers are what a real browser would produce, and
- the same visitor (same browser, same network) is the one answering.

If all is well, it gives the browser a **pass**: a signed cookie, and sends
it back to the page it originally wanted.

The pass only works:

- **on this site**,
- **from the same network** (by default, the same neighbourhood of addresses,
  so a phone that changes address within its provider's network keeps working),
- **in the same browser**, and
- **until it expires**.

So a pass cannot be handed around a botnet or sold. Every network and every
browser identity a bot operator uses has to do the work separately.

### 5. Every later request

Each later request just carries the pass. Checking it takes about a
microsecond and touches nothing but memory, so your site is not slowed
down.

## Extra checks you can turn on

### Page budget

You can say that a pass buys a certain number of pages, for example 300.
A person reading your site will rarely get near that. A scraper downloading
your whole site has to do the work again every 300 pages, from every
identity it uses.

### "Did you actually look at it?"

The most common trick against checks like this is to solve the challenge
once in a real browser, then hand the pass to a fast, simple program that
downloads pages without displaying them.

With the render beacon turned on, every page sent under a pass carries a
small hint saying "you'll also want this stylesheet". Browsers fetch it
automatically while showing the page. Programs that only want the text
don't. A pass that keeps collecting pages without ever fetching the hint
gets used up.

### Does the connection match the browser?

When your server handles HTTPS itself, Coleice compares how the connection
was set up with the browser the visitor claims to be. Chrome and Safari
set up connections in a recognisable way; a script that merely *says* it is
Chrome usually doesn't. The result is available to your configuration, so
you can make the challenge harder for such visitors.

### Reputation

The optional `coleice-reputation` package downloads freely published lists
every six hours and builds a small database that tells Coleice:

- which network an address belongs to,
- whether it is a cloud provider or hosting company,
- whether it is a Tor exit,
- whether it is on Spamhaus's list of hijacked and criminal networks, and
- whether it is a verified search engine or AI crawler (published by Google,
  Bing, Apple, DuckDuckGo, OpenAI, Anthropic, Perplexity, Common Crawl).

Reputation **never blocks anyone by itself**. Real people use VPNs, work from
offices whose traffic leaves through a cloud provider, and use Tor for good
reasons. You decide how much weight it carries, typically by making the
challenge a little harder for higher-risk networks, and by letting verified
search engines straight through.

## What it cannot do

Be clear-eyed about this. Nothing a visitor cannot see can reliably tell a
person from a program driving a *real* browser (headless Chrome, or an AI
agent clicking around on someone's behalf). That includes Cloudflare.

What Coleice does instead is make every such visit **cost** something: CPU
time and memory per identity, a fresh effort every so many pages, and a real
browser that actually renders what it fetches. That is affordable for a
person and expensive at scale, which is where bots make their money.

Coleice is open source. Studying the code does not let anyone skip the work;
it only lets them do the work outside a browser, and the memory-hungry
design means that buys them very little.

## Privacy

- The only cookie is the pass. It holds the network, browser and site it is
  bound to as a hash (not in readable form, though someone holding the cookie
  and knowing the browser could work out the network by trying them all),
  alongside its expiry time and signature.
- Nothing is sent to third parties. All checks happen in your nginx.
- With the page budget turned on, nginx keeps a small in-memory counter per
  pass (a random identifier and two numbers). To limit wasted verification
  work, it also keeps, for a minute, a counter per IP address (or IPv6 /64)
  that sends wrong solutions, under a hash of the address. All of it
  disappears when it expires or nginx restarts.
- Reputation lookups happen locally. The only outside connections are the
  downloads of the public lists, and only once you turn the timer on.
- The page loads nothing from anywhere but your own site: no fonts, no
  analytics, no scripts from elsewhere.

## Running it

### Getting started

1. Install `libnginx-mod-http-coleice`. It creates a random secret key in
   `/etc/coleice/secret`.
2. In nginx's `http` block: `coleice_secret_file /etc/coleice/secret;`
3. In each location you want protected: `coleice on;`
4. Reload nginx.

See `/usr/share/doc/libnginx-mod-http-coleice/examples/coleice.conf` for a
fuller example.

### Leave these unprotected

- APIs, webhooks, RSS feeds and health checks: the programs calling them
  cannot run a browser.
- `robots.txt`, `favicon.ico` and similar well-known files.
- Anything your monitoring service checks, or let it through with
  `coleice_bypass`.

### Several servers

Copy the same secret file to every server and keep their clocks in sync
(any normal time service does). A pass from one works on all of them.

### Changing the secret

Add the new secret *above* the old one, reload, wait at least as long as a
pass lasts, then remove the old one and reload again. Nobody gets logged
out.

### Watching what it does

Add `$coleice_result` to your access log format. Each request then says
whether it was challenged, passed, verified, refused, or had its budget used
up. `$coleice_probe` shows whether the layout check matched, and
`$coleice_tls` and `$coleice_score` show the other signals.

A good way to start is to run with the defaults for a week, watch the logs,
and only then add budgets, the render beacon, or reputation weighting.

### Search engines

Search engine crawlers don't run challenges. If you want them to keep
indexing protected pages, install `coleice-reputation`, enable its timer,
and let the `search` flag through (the example configuration shows how).
Only addresses that the search engines themselves publish are trusted;
anyone can *claim* to be Googlebot.

### The reputation lists

Each server downloads the lists itself, every six hours (at a random minute,
so many servers don't all ask at once). Each list is fetched at most once an
hour, however often the updater runs, and an unchanged list costs a quick
"nothing new" reply rather than a full download. If a list can't be
downloaded, the previous copy is kept, so a source being down never empties
your database.

The downloads run as a separate user, `coleice`, which can write the
database and nothing else. Not as root, and not as the web server's user:
a fault in a download can't reach your system or your site, and a fault in
your site can't tamper with the lists.

The sources and their terms are listed in
`/etc/coleice/reputation.conf`. Spamhaus asks that it be credited when its
list is used in a product; the updater records that credit in
`/var/lib/coleice/SOURCES`.
