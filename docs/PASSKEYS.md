# Passkeys and security keys

A passkey is a key on a device: the fingerprint reader of a laptop, a phone, or a security key on USB. After the password, the browser asks the device, and its owner touches it or enters its PIN. Nothing has to be typed that somebody else could use.

A code from an app can be phished: a false page asks for it and signs in with it at once. A passkey answers only the address that it was made for. So the Information Security Manual asks for something like it (ISM-1682).

> **Not yet tried with a real device.** So far, only automated tests have used passkeys: a test program and the virtual device in Chromium. Nobody has tried a physical security key or a phone. Try the devices and browsers that your people have before you set `GANTRY_REQUIRE_PASSKEY`.

## Turn them on

Tell Gantry its address in the browser, and restart it:

```bash
GANTRY_PUBLIC_URL=https://gantry.agency.gov.au
```

It needs a name, because browsers offer no passkeys for IP addresses, and HTTPS (only `http://localhost` works without). Then everybody can open **Account**, **Passkeys and security keys**, and click **Add**. A second one, on another device, helps if the first gets lost.

An account with a passkey signs in with password and passkey. Codes from an app do not work for it any more, or a false page could ask for those instead. Recovery codes still do, once each.

With single sign-on, the identity provider does all of this, and there is nothing to set up in Gantry.

## Make them a must

```bash
GANTRY_REQUIRE_PASSKEY=true
```

Then a passkey is needed to review transfers, to change anything that only administrators may, to share files for download, and to make API keys as a reviewer or an administrator. Single sign-on counts too, if the provider asked for a second factor; check that it asks for one that cannot be phished. Codes from an app do not count, and neither do API keys that were made without a passkey.

Whoever did not sign in with a passkey cannot add one with the password alone then, or somebody who knows the password could add their own. They need a code from an administrator, which counts once, for a day:

1. The first administrator gets it on the server: `gantry --data-dir /data --passkey-code admin`
   With `GANTRY_TWO_ADMINISTRATORS`, the second one gets it there too: one asks for a code and another one approves it, and both need a passkey for that.
2. For everybody else, an administrator opens **Users**, the pencil on their row, and clicks **Make a code for a passkey**.
3. Give the code to the person, not to a mail address, and check that it is really them.
4. They enter it under **Account**, **Add**.

With [`GANTRY_TWO_ADMINISTRATORS`](reference/CONFIGURATION.md#--two-administrators--gantry_two_administrators), a code needs two administrators as well. The one who approves it gets the code and gives it to the person. The one who asked for it does not see it. Once there are two administrators, nobody gets both the password that they chose for an account and its code:

- Whoever last chose the password of the account cannot approve a code for it. They ask for the code, and the other one approves it.
- If an administrator sets a new password for the account, its code ends. So set the password first.

Before you turn this on, look under **Users** at who has a passkey already. Those were added with the password alone. If you are not sure that one belongs to its account, reset it.

## If somebody loses their passkey

- With another passkey, they sign in with that, and remove the lost one under **Account**. That also ends their API keys and other sessions, and drops the changes that they asked for and that still wait, because somebody who has the lost one can have made some.
- With a recovery code, they sign in, add a new passkey, and then remove the lost one. Where passkeys are a must, adding one needs a code from an administrator too.
- If somebody else could know the password as well, they change it.
- Otherwise, an administrator checks who is asking, opens **Users**, the pencil, and clicks **Reset**. It takes all passkeys and codes from the account, signs it out everywhere, and ends its API keys. If somebody else could know the password, set a new one as well.
- If no administrator is left who can do that: `gantry --data-dir /data --remove-second-factor admin`, on the server. With `GANTRY_REQUIRE_PASSKEY`, then also run `gantry --data-dir /data --passkey-code admin`. With `GANTRY_TWO_ADMINISTRATORS`, a reset needs two others with a passkey, so with two administrators in all, do it on the server. Changes that the account asked for still wait then. Refuse them, or restart Gantry, if somebody else could have asked.

Administrators cannot reset their own second factor. Somebody who sits down at their screen could do that too.

## If you go back to an older version

**Versions before v0.1.0 do not know passkeys.** With one of them, an account that has a passkey signs in with its password alone, or with the password and a code if it also has codes from an app. They also know neither `GANTRY_REQUIRE_PASSKEY` nor `GANTRY_TWO_ADMINISTRATORS`. If you have to go back, keep people away from the server until you have the new version again, or turn off the accounts with a password first and use single sign-on.

## If the address changes

Passkeys do not move to another name. After a change of the host in `GANTRY_PUBLIC_URL`, the log says at the start how many do not work, and their owners cannot sign in with them. A recovery code still works; without one, an administrator has to reset them. Nobody gets in with less. Give out new ones before you move, or keep the name.

Another port or path does not matter to passkeys, but the address has to be the one in the browser.

## What Gantry checks, and what not

- The address, the question that it asked, the signature, and that the owner touched the device and unlocked it (user verification). Each answer counts once. If a device counts its uses, a copy of it is noticed.
- **Not which make of device it is.** Passkeys that a phone or a password manager copies to other devices count too. If you need keys that never leave the hardware, hand them out yourselves, or use single sign-on with a provider that checks it.
- Whoever has the cookie of a session is signed in without a passkey until it ends. An administrator's can also make other accounts. **With the password as well, they can add a passkey of their own,** and remove the owner's: Gantry does not ask for the passkey again. After such a theft, reset the account and set a new password. See [the settings for sessions](reference/CONFIGURATION.md#--session-hours--gantry_session_hours).
- **Looking needs no passkey, also where they are a must.** Somebody who signed in with the password alone sees what the account may see: a reviewer the transfers that wait, and an administrator the accounts and settings. If that is too much, use single sign-on, and turn off the accounts with a password.
- The audit log has every passkey that was added, removed, or refused, what each sign-in was done with (`second_factor`), and the address of the computer.
