# Changes

> Route: `/changes` · Source: `frontend/src/pages/ChangesPage.tsx` · Access: administrators only, if the server has `GANTRY_TWO_ADMINISTRATORS`

## Purpose and access

With [`GANTRY_TWO_ADMINISTRATORS`](../CONFIGURATION.md#--two-administrators--gantry_two_administrators), a second administrator approves each change to the rules before Gantry makes it. The changes that wait for that are on this page. The menu has it under **System**, with the number of changes that wait for you.

## Ask for a change

Make the change where you always make it, for example in a transfer policy, and save it. Gantry says **Another administrator has to approve this change** and brings you here. Nothing has changed yet.

If Gantry [can send mail](../CONFIGURATION.md#gantry_notify_smtp_addr-and-gantry_notify_smtp_from), the other administrators with an email address get one, which says that a change waits, and not what it is. Otherwise tell them yourself. **Take back** drops the change. If you save the same thing again, the newer change replaces the older one.

## Decide about a change

Under **For you to decide** is what others asked for: what it is about, who asked and when, and every setting that would be different, with its value now and after the change. For lists, it says what is added and removed. Above that are the most important consequences in words, such as "Files are released without being cleaned." Passwords and keys are not shown, only that there is a new one, and neither are parts of an address that can have one in them. Letters that nobody would see are shown as their number, such as `‹U+202E›`. If something is to be deleted, you see what it is now.

- **Approve** makes the change at once.
- **Refuse** drops it. That is not possible if it is about your own account.

| Message | What it means |
| --- | --- |
| `This was changed in the meantime. Nothing was changed, so ask for it again` | Somebody else changed the same thing first. Look at it as it is now. |
| `… is no administrator any more. …` | Whoever asked for the change, or approved it, lost the role. |
| `You chose the password of this account, so you cannot approve this. …` | You could have signed in as that person, also if the password was changed since. The change still waits: a third administrator can approve it, or you ask for the same thing and the other one approves it. |
| `An administrator chose the password of this account in the meantime. …` | They could sign in as that person now. Look at the account, and ask again. |
| `… was signed out in the meantime. …` | Whoever asked or approved got a new password, changed how they sign in, or lost their access, while the change was on its way. It can have been somebody else in their account. |
| `This change does not wait any more. …` | Somebody else decided, it waited for more than 7 days, or Gantry was restarted. |

If somebody gives an account a password, they can sign in with it until the person has changed it. The page says so. Think of that before you approve a new administrator.

You cannot approve your own changes. Who asked and who approved is in the audit log on [System status](status.md#audit-log): search for `change.`.

## API

- `GET /api/v4/change`: the changes that wait
- `POST /api/v4/change/{id}` with `{"approve": true}` or `{"approve": false}`, for a signed-in browser and not for API keys
