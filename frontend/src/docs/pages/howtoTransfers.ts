import type { DocPage } from '../types';

export const PAGES: DocPage[] = [
  // ---------------------------------------------------------------------------
  // How-to: cross-domain transfers & external dropboxes
  // ---------------------------------------------------------------------------
  {
    slug: 'cross-domain-transfers',
    group: 'How-to guides',
    title: 'Cross-domain transfers & external dropboxes',
    summary:
      'Send files from one system to another, approve files that are held, exchange files with people outside, and watch folders.',
    primaryAction: { label: 'Open Transfers', to: '/transfers' },
    sections: [
      {
        id: 'send-a-file',
        heading: 'Send a file',
        paragraphs: ['If the file is locked, its password goes under **More options**.'],
        steps: [
          {
            title: 'Open the tab Send a file and choose the file',
            body: 'You can also paste text.',
            actionLabel: 'Open Send a file',
            actionTo: '/transfers?tab=send',
          },
          {
            title: 'Choose the Transfer policy',
            body: '**From** and **To** come from it, and can be changed. The tab **Policies** says what each policy allows.',
          },
          { title: 'Choose the Gatekeeper profile that checks the file', body: '' },
          {
            title: 'Set the marking of the file, and the marking where it goes',
            body: 'They decide whether the file goes up, down, or stays at the same level. The names under **From** and **To** do not.',
          },
          { title: 'Say Why the file is needed', body: 'It is required.' },
          {
            title: 'Tick Urgent if somebody should look at it soon',
            body: 'The file is then always held for a reviewer.',
          },
          { title: 'Click Send file', body: '' },
        ],
        table: {
          headers: ['Outcome', 'What it means'],
          rows: [
            { cells: ['**Released**', 'It passed. **Download cleaned file** has the result if the file was changed.'] },
            { cells: ['**Held for review**', 'Somebody else has to decide. **Open transfer** shows why.'] },
            { cells: ['**Blocked**', 'It was refused. **Checks** says why.'] },
          ],
        },
      },
      {
        id: 'send-a-file-to-a-lower-marking',
        heading: 'Send a file to a lower marking',
        paragraphs: [
          'Choose a policy that allows it: `bidirectional-controlled`, `external-exchange`, or one of your own. Under `one-way-low-to-high`, such a file is held, and nobody can release it.',
          'With the policies that come with Gantry, somebody else always has to approve a file that goes down.',
        ],
      },
      {
        id: 'send-files-from-a-program',
        heading: 'Send files from a program',
        paragraphs: [
          '`POST /api/v4/transfer/submit` takes the file and the same settings. Send an `Idempotency-Key`, so that a second attempt gives the first decision again instead of a second transfer. It counts for 24 hours. The same key with another file gives `409`.',
          'A `callback_url` gets a message when the status changes. It has to start with `https://`, and its host has to be in `GANTRY_CALLBACK_ALLOWED_HOSTS`.',
        ],
      },
      {
        id: 'approve-a-file',
        heading: 'Approve a file',
        paragraphs: [
          'You need the role approver or administrator. You can never decide about a file that you submitted, or that came through a share or watched folder of yours, even as an administrator.',
          'If the policy asks for several people, the file is released when enough have approved. The panel says who has.',
        ],
        steps: [
          {
            title: 'Open the tab Quarantine and click a transfer',
            body: 'The number on the tab says how many wait.',
            actionLabel: 'Open Quarantine',
            actionTo: '/transfers',
          },
          { title: 'Read who sent it, where it goes, for what, and Why it is held', body: '' },
          {
            title: 'Click Look at the content and read to the end',
            body: 'It shows the text as it would leave, with markings and sensitive data highlighted, and lists what the file hides. Some policies ask for this before you approve.',
          },
          { title: 'Enter the Reason for your decision', body: '' },
          {
            title: 'Choose Approve and release, Mark remediated, or Reject',
            body: 'Gantry asks before it does any of these. After the last two, the file that is held stays for 7 days. If it was a mistake, a reviewer can click **Put back for review** in that time.',
          },
        ],
      },
      {
        id: 'release-a-file-in-an-emergency',
        heading: 'Release a file in an emergency',
        paragraphs: [
          '**Urgent override** is there for administrators, if the policy allows it. It releases a file although checks failed, and flags the audit log for a security officer. It never lets a file go down under a policy that forbids that.',
        ],
      },
      {
        id: 'let-somebody-outside-send-you-files',
        heading: 'Let somebody outside send you files',
        paragraphs: [
          'What they send is checked under the policy `external-exchange`. If it is held, somebody other than you has to approve it.',
          '**Revoke** in the list stops a link at once.',
        ],
        steps: [
          {
            title: 'Open the tab External shares and say Who it is for',
            body: 'Leave **They can** at `send files`.',
            actionLabel: 'Open External shares',
            actionTo: '/transfers?tab=shares',
          },
          { title: 'Choose the Gatekeeper profile that checks what they send', body: '' },
          { title: 'Choose the Marking of what they send', body: 'They see it on their page. Leave the lowest one unless you agreed on more.' },
          { title: 'Set how long the link works, and how often', body: 'At first, that is 24 hours, and once. If a download breaks off, the same browser can try again without a new use, three times at most. A file that they send counts as soon as Gantry has all of it.' },
          {
            title: 'Add a passphrase',
            body: 'Use plain letters, digits, and signs. Send it another way than the link, such as by phone. After 10 wrong ones, the link ends, and you get a mail.',
          },
          {
            title: 'Click Create share, and then Copy link',
            body: 'Gantry does not keep the link, and cannot show it again.',
          },
        ],
      },
      {
        id: 'let-somebody-outside-download-a-file',
        heading: 'Let somebody outside download a file',
        paragraphs: [
          'You need the role approver or administrator. Do the same, but choose `download a file` or `do both` under **They can**, and enter the **SHA-256 of the file**, which has to be in Gantry. They see the name that a reviewer released, or else the one that it was submitted under. If Gantry knows no name that they may see, it is a number with the ending `.bin`. Fill in **Name that they see (optional)** for another one.',
          'A file with a marking above the lowest one has to go through a transfer to a lower marking or to outside first, which somebody else approved. The share ends when that release does.',
        ],
      },
      {
        id: 'watch-a-folder',
        heading: 'Watch a folder',
        paragraphs: [
          'For administrators. Gantry takes files from the folder by itself, checks them like any other transfer, and delivers what may leave.',
          'Whoever last saved the folder cannot approve the files that come from it. SFTP and SMB servers, S3, Azure Blob, and SharePoint are set up through the API.',
        ],
        steps: [
          {
            title: 'Open the tab Watched folders, click Add folder, and give it a Name',
            body: '',
            actionLabel: 'Open Watched folders',
            actionTo: '/transfers?tab=folders',
          },
          {
            title: 'Say which folder to watch, and where released and held files go',
            body: 'All three are below `<data-dir>/transfers/`, and none may be inside another.',
          },
          { title: 'Choose the policy, the profile, and the markings', body: '' },
          {
            title: 'Click Save',
            body: 'Gantry looks every 30 seconds, unless you change that. **Run now** takes up to 32 files at once.',
          },
        ],
      },
      {
        id: 'ask-for-signatures',
        heading: 'Let only signed files through',
        paragraphs: [
          'Gantry checks the signatures of PDF files and S/MIME mails, and holds a file that does not match its signature. Cleaning removes signatures, so the transfer and its receipt say who signed. Office files are not checked.',
          'Everybody can make a certificate with any name in it. So a policy has to say whose signatures count.',
        ],
        steps: [
          {
            title: 'Open the tab Policies and click Edit next to a policy',
            body: 'For administrators.',
            actionLabel: 'Open Policies',
            actionTo: '/transfers?tab=policies',
          },
          {
            title: 'Under Signatures, click Add certificate',
            body: 'Choose the certificate of an authority, such as the root of your department, or of one person. With an authority, Gantry trusts everybody whose certificate it made. Compare the fingerprint with one that you got from the owner in another way.',
          },
          {
            title: 'Tick Only files with a trusted signature may go through',
            body: 'Without this, other files go through as before. With it, Gantry holds everything that is not a signed PDF file or mail, also signed Word files. In an archive, every file has to be signed.',
          },
          { title: 'Click Save', body: '' },
        ],
      },
      {
        id: 'check-the-log-every-month',
        heading: 'Check the log every month',
        paragraphs: [
          'For auditors and administrators. The Information Security Manual asks somebody to look at a part of the transfers every month, and at all of them on SECRET and TOP SECRET systems (ISM-1294 and ISM-0660). Gantry compares each one with the audit log, and shows those that stand out and some that chance picks.',
        ],
        steps: [
          {
            title: 'Open the tab Log checks and click Start the check',
            body: 'It is about all transfers since the last check. The tab says **due** after 31 days.',
            actionLabel: 'Open Log checks',
            actionTo: '/transfers?tab=log',
          },
          {
            title: 'Click As it should be or Not right for each transfer',
            body: 'If something does not fit, write down why. Somebody else has to look at those that you sent or decided about.',
          },
          {
            title: 'Click Finish the check',
            body: 'Write down what happens about what was wrong, and whether the changes to the rules were right. Nothing can be changed after that.',
          },
          {
            title: 'Open the check under Earlier checks and click Signed report',
            body: 'Keep both files for an assessment.',
          },
        ],
      },
      {
        id: 'sign-in-and-two-factor-authentication',
        heading: 'Sign-in and two-factor authentication',
        paragraphs: [
          'Reviewers should use two-factor authentication. Each person sets it up on Account. Administrators connect an identity provider on Users, tab **Single sign-on**.',
        ],
        table: {
          headers: ['What', 'Where'],
          rows: [
            { cells: ['Two-factor authentication', 'Account'], actionLabel: 'Open Account', actionTo: '/account' },
            {
              cells: ['Single sign-on', 'Users, tab **Single sign-on**'],
              actionLabel: 'Open Users',
              actionTo: '/admin/users?tab=sign-on',
            },
          ],
        },
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Console reference: Transfers
  // ---------------------------------------------------------------------------
  {
    slug: 'console-transfers',
    group: 'Console reference',
    title: 'Transfers',
    summary:
      'Decide about files that are held, send a file, change transfer policies, share files with people outside, and watch folders.',
    primaryAction: { label: 'Open Transfers', to: '/transfers' },
    sections: [
      {
        id: 'purpose-and-access',
        heading: 'Purpose and access',
        paragraphs: [
          'Send files from one system to another under a transfer policy, decide about files that are held, let people outside send or download files, and let Gantry watch folders. It is in the group **Clean & transfer**.',
        ],
        table: {
          headers: ['Tab', 'Address', 'What it is for'],
          rows: [
            {
              cells: [
                '**Quarantine**',
                '`/transfers`',
                'Transfers, and decisions about those that are held. The number is how many wait for a decision.',
              ],
            },
            { cells: ['**Send a file**', '`?tab=send`', 'Send one file'] },
            { cells: ['**Policies**', '`?tab=policies`', 'Which way files may go, and what is asked of them first'] },
            { cells: ['**External shares**', '`?tab=shares`', 'Links for people without an account'] },
            {
              cells: [
                '**Watched folders**',
                '`?tab=folders`',
                'Folders and stores that Gantry takes files from by itself',
              ],
            },
            {
              cells: [
                '**Log checks**',
                '`?tab=log`',
                'The monthly look at what went through. For auditors and administrators.',
              ],
            },
          ],
        },
      },
      {
        id: 'links-to-this-page-and-who-can-do-what',
        heading: 'Links to this page, and who can do what',
        paragraphs: [
          '`/transfers?id=<transfer ID>` opens the **Quarantine** tab with that transfer selected, however old it is. Two-factor authentication is on Account, and single sign-on is on Users.',
          'With an API key, administration also needs the `E` permission, and a share for downloading needs `R`.',
        ],
        table: {
          headers: ['What', 'Who'],
          rows: [
            { cells: ['Send a file', 'Everybody, if the marking of the file is within their clearance'] },
            {
              cells: [
                'See transfers',
                'Approvers, auditors, and administrators see all within their clearance. Others see their own.',
              ],
            },
            {
              cells: [
                'Approve, reject, or mark as remediated',
                'Approvers and administrators, but never for a file that they submitted or sponsored',
              ],
            },
            { cells: ['**Urgent override**', 'Administrators, if the policy allows it'] },
            { cells: ['Download a released file', 'Whoever submitted it, approvers, auditors, and administrators'] },
            {
              cells: [
                'Change transfer policies',
                'Administrators. Others do not see the words, caveats, and passwords of a policy.',
              ],
            },
            {
              cells: [
                'Create a share for sending files',
                'Everybody. Those who are not administrators can have 50 active shares.',
              ],
            },
            { cells: ['Create a share for downloading', 'Approvers and administrators'] },
            {
              cells: [
                'See and revoke shares',
                'Administrators see and revoke all. Auditors see all. Others see and revoke their own.',
              ],
            },
            { cells: ['Watched folders', 'Administrators'] },
            {
              cells: [
                'Log checks',
                'Auditors and administrators, but nobody judges a transfer that they sent, sponsored, or decided about',
              ],
            },
          ],
        },
      },
      {
        id: 'quarantine',
        heading: 'Quarantine',
        paragraphs: [
          'Transfers waiting for a decision come first, then the newest. Choose **All** or **Pending review** beside the search field. **Mail not delivered** appears when there is any. Open **Filter** for **Released**, **Rejected**, **Remediated** or **Expired**. Close **Filter** and the chosen status stays above the list. Use the × beside it to return to **All**. Up to 500 pending transfers and 500 undelivered mails load initially; when more exist, the count shows `500+` with a notice. **Load older transfers** gets more. Search (1 or more characters) runs on the server within the active status filter across name, subject, submitter, sponsor, domain, ID, and hold reason codes or details, offers **Load more matches** when more than 500 match, (if transfers left the list in the meantime, it starts again, so that none is left out), and reports that search is incomplete with **Try again** if a server search fails.',
          'Each entry says from where to where the file goes, its marking, who sent it, and, while it waits, why it is held and when it expires. Released ones have **Download**.',
          'A click shows the transfer on the right, or below on a narrow screen: the submitter, direction, domains, marking, policy, profile, ID, SHA-256, purpose, how long it is kept, and **Why it is held**.',
          'Only administrators see which word of the policy a file matched.',
        ],
        table: {
          headers: ['Why it is held', 'Code in the API'],
          rows: [
            { cells: ['Goes to a lower marking', '`high_to_low_release`'] },
            { cells: ['May be malicious', '`threat_score_exceeded`'] },
            { cells: ['Has sensitive data', '`dlp_violation`'] },
            { cells: ['Could not be cleaned', '`cdr_disallowed`'] },
            { cells: ['Locked with a password', '`encrypted_archive`'] },
            { cells: ['Unknown kind of file', '`unsupported_file_type`'] },
            { cells: ['Not what its name says', '`type_mismatch`'] },
            { cells: ['Has a known vulnerability', '`cve_gate_blocked`'] },
            { cells: ['Not allowed by the policy', '`directional_blocked`'] },
            { cells: ['Needs approval', '`manual_hold`'] },
            { cells: ['The marking does not fit', '`marking_mismatch`'] },
            { cells: ['The Purview label does not fit', '`mip_label_mismatch`'] },
            { cells: ['Protected by rights management', '`rms_protected`'] },
            { cells: ['Has a word on the list', '`dirty_word_match`'] },
            { cells: ['Has a caveat that is not allowed', '`caveat_blocked`'] },
            { cells: ['A kind of file that is not allowed', '`kind_not_allowed`'] },
            { cells: ['The signature does not match the file', '`signature_broken`'] },
            { cells: ['No signature that the policy trusts', '`signature_missing`'] },
            { cells: ['Does not match its checksum', '`checksum_mismatch`'] },
            { cells: ['Could not be looked into', '`not_checked`'] },
            { cells: ['Data does not fit its schema', '`structured_data_invalid`'] },
          ],
        },
      },
      {
        id: 'decide-about-a-transfer',
        heading: 'Decide about a transfer',
        paragraphs: [
          '**Take back the release** is on a released transfer, for reviewers, administrators, and whoever sent it. It asks why. Nobody can get the file through this transfer after that, and its links end. Other transfers of the same file that were released stay released. The page says where the file had gone before. Copies that are out already stay where they are. It is not there for a mail that the mail server has taken already.',
          'Gantry asks before it records a decision. If it refuses one, the reason stays above the buttons. A decided transfer shows who decided, when, why, and whether they had read the content to the end.',
          '**Look at the content** shows the text of the file as it would leave, with its pictures. Markings, sensitive data, and words that the policy names are highlighted, and a click on one in the list goes to the next place. It also lists security labels, hidden text, text that tells an AI what to do, and what could not be shown. Each look is in the audit log.',
        ],
        callout: {
          tone: 'info',
          title: 'Urgent override',
          body: 'If nobody can approve a transfer, the approval button is disabled and there is no override. Reject it and ask the sender for a fresh submission after checking the reasons. **Urgent override** is for administrators. It releases the file even if checks failed, if the policy allows that. It never lets a file go down under a policy that forbids it, and never releases a file that rights management protects. The audit log is flagged for a security officer.',
        },
        steps: [
          {
            title: 'Select a transfer that is Pending review',
            body: 'If you sent it, it says "You sent this file, so somebody else has to approve it.", and there are no buttons. If you are not a reviewer, it says "Only an approver or an administrator can decide."',
          },
          {
            title: 'Read what leaves if you approve',
            body: 'It is the cleaned copy, with its new name if that changes, or the file as it was sent.',
          },
          {
            title: 'Click Look at the content and read to the end',
            body: 'Some policies ask for this before you approve. Next to the button it then says "You read it to the end."',
          },
          { title: 'Enter a Reason for your decision', body: 'It is required.' },
          {
            title: 'Make your decision',
            body: '**Approve and release**. If the policy needs more people, this records your approval, and the file is released when all have approved. The panel says who has. **Mark remediated**, if it was solved in another way. The file is not released. **Reject**. The file is not released.',
          },
          {
            title: 'Click Next one that waits',
            body: 'It opens the next file that you can decide about. A reason that you have begun for another file is still there when you come back to it, as long as the page is open.',
          },
          {
            title: 'If a rejection was a mistake, click Put back for review',
            body: 'That works for 7 days (`GANTRY_REJECTED_DAYS`), for reviewers who did not send the file, and not for what Gantry itself refused. The transfer waits again and needs all approvals again. After that, the copy that is held is deleted. Whoever sent a file that still waits has **Call it off**.',
          },
        ],
      },
      {
        id: 'held-mail',
        heading: 'Held mail',
        paragraphs: [
          'If the mail gateway runs, a held mail is a transfer like others. In the list, its subject stands below the name of the part that was the problem: an attachment, `body.txt` or `body.html` for the text, or `message.eml` for the whole mail. The search field finds the subject and the addresses too.',
          '**Part of a mail** says who sent it, to whom it goes, and the subject. If the mail itself names another sender than the one that it came from, both are shown.',
          '**Delivered** means the mail server accepted the message. Check the inspection notes on the transfer and in the partner report. They include parts first checked after approval.',
          'If you approve it, Gantry checks the whole mail again and sends it to all recipients. The approval covers only the problems that are listed: if anything else is found, the mail is held again, with a link to it. You cannot decide about a mail that came from your own address, which is the one in your account. After 30 days, a held mail expires.',
          'Reviewers with an email address get a mail when something waits for them, at most one in 15 minutes. The number next to **Transfers** and **Overview** say it too. The list says whether an approved mail was **Delivered** or waits for the mail server. **Send now** tries again at once, for example after the mail server was repaired.',
        ],
        table: {
          headers: ['What it says after the approval', 'What to do'],
          rows: [
            { cells: ['**The mail was delivered**', 'Tell the sender, who has heard that it was refused. If your mail server refused some of the recipients, they are named.'] },
            { cells: ['**Another part of it has to be decided too**', 'Click the link, and decide about that'] },
            { cells: ['**Gantry tries again for up to five days**', 'Your mail server or the antivirus does not answer. Tell an administrator.'] },
            { cells: ['**Gantry does not try again**', 'The mail server refused it, or the rules do not allow it any more. Ask the sender for another way.'] },
          ],
        },
      },
      {
        id: 'when-an-approval-is-refused',
        heading: 'When an approval is refused',
        paragraphs: [
          'A download can be refused later for similar reasons: the transfer expired, or its policy was deleted or no longer allows it.',
        ],
        table: {
          headers: ['Message', 'Why'],
          rows: [
            {
              cells: [
                '`Separation of duties violation: …`',
                'You submitted or sponsored it. Administrators are no exception.',
              ],
            },
            {
              cells: [
                '`Directional policy \'<name>\' no longer exists; transfer cannot be approved`',
                'The policy was deleted',
              ],
            },
            {
              cells: [
                '`Policy \'<name>\' prohibits high-to-low release; …`',
                'The policy does not let files go down. No override helps.',
              ],
            },
            {
              cells: [
                '`RMS-encrypted files cannot be inspected by the gateway …`',
                'Remove the protection and send the file again',
              ],
            },
            {
              cells: [
                '`The policy does not allow this to go. …`, `Something was found that cleaning does not take away. …`',
                'Only an administrator can release it, with **Urgent override**',
              ],
            },
            {
              cells: [
                '`Reviewer \'<name>\' has already approved transfer \'<id>\'; …`',
                'Somebody else has to approve too',
              ],
            },
            {
              cells: [
                '`Reviewing transfers needs multi-factor authentication (GANTRY_REQUIRE_MFA)…`',
                'Sign in with a second factor. See Account.',
              ],
              actionLabel: 'Account',
              actionTo: '/docs/console-account',
            },
            { cells: ['`This transfer has expired. …`', 'Send the file again'] },
            { cells: ['`<name> has released this transfer already. …`', 'A colleague was faster. Only their decision counts.'] },
            {
              cells: [
                '`The record of this transfer does not fit the audit log, …`',
                'Somebody changed the database without Gantry. Tell an administrator at once.',
              ],
            },
          ],
        },
      },
      {
        id: 'send-a-file',
        heading: 'Send a file',
        steps: [
          { title: 'Choose Upload file or Paste text', body: '' },
          {
            title: 'Choose the Transfer policy',
            body: '`external-exchange` is chosen at first. **From** and **To** can be changed. If **To** is empty, enter who gets the file. They are names for the record. What decides the direction is the markings.',
          },
          { title: 'Choose the Gatekeeper profile that checks the file', body: '' },
          {
            title: 'Set Marking of the file and Marking where it goes',
            body: 'The first one is empty, because nobody else knows it. A partner later sees only the marking that the file was released under.',
          },
          { title: 'Say Why the file is needed', body: 'It is required.' },
          {
            title: 'Tick Urgent if somebody should look at it soon',
            body: 'The file is then always held for a reviewer.',
          },
          { title: 'Click Send file', body: '' },
        ],
      },
      {
        id: 'more-options',
        heading: 'More options',
        paragraphs: ['**More options** has:'],
        table: {
          headers: ['Field', 'What it does'],
          rows: [
            {
              cells: [
                '**Password of the file**',
                'Opens a locked ZIP, 7z, or PDF file. At most 256 bytes. Gantry also tries the passwords of the policy, at most 8 in all.',
              ],
            },
            {
              cells: [
                '**SHA-256 checksum from the sender**',
                'Gantry refuses the file if it has another one, so that nobody sends a damaged or changed file.',
              ],
            },
            {
              cells: [
                '**Idempotency key**',
                'For programs that may send the same file twice. The same key with the same file gives the first decision again for 24 hours. **UUID** makes one. The same key with something else is refused with `409`.',
              ],
            },
            {
              cells: [
                '**Callback URL**',
                'Gets a message when the status changes. It has to be `https://`, and its host has to be in `GANTRY_CALLBACK_ALLOWED_HOSTS`. For a file that goes down, the message comes after the final decision.',
              ],
            },
          ],
        },
      },
      {
        id: 'the-outcome',
        heading: 'The outcome',
        paragraphs: [
          'The outcome is next to the form.',
          'Below it are the threat score, how much sensitive data was found, whether the file was cleaned, and what each of the **Checks** said.',
          'A file is held if the policy does not allow the direction or asks for approval, if a check of the Gatekeeper fails, if not all of it could be scanned or opened, if its markings, labels, words, or caveats do not fit, or if it is urgent.',
          'Transfers that are sent here have no expiry date. The API can set one with `retention_days`.',
        ],
        table: {
          headers: ['Outcome', 'Meaning'],
          rows: [
            { cells: ['**Released**', 'It passed. **Download cleaned file** has the result if the file was changed.'] },
            { cells: ['**Held for review**', 'Somebody has to decide. **Open transfer** shows it in **Quarantine**.'] },
            { cells: ['**Blocked**', 'It was refused, and is stored as rejected'] },
          ],
        },
      },
      {
        id: 'policies',
        heading: 'Policies',
        table: {
          headers: ['Column', 'Content'],
          rows: [
            { cells: ['**Name**', 'Hover for the description'] },
            { cells: ['**Domains**', 'From where to where'] },
            {
              cells: [
                '**May go to**',
                'A higher, the same, or a lower classification, and the highest that is allowed',
              ],
            },
            { cells: ['**Before release**', 'What is asked of a file. **Weak** says what the policy leaves out.'] },
          ],
        },
      },
      {
        id: 'policies-that-come-with-gantry',
        heading: 'Policies that come with Gantry',
        paragraphs: ['Three policies come with Gantry:'],
        table: {
          headers: ['Policy', 'What it is for'],
          rows: [
            {
              cells: [
                '`one-way-low-to-high`',
                'Files go up from PROTECTED to SECRET once they are cleaned, and nothing comes back down. It cannot be opened for the other direction.',
              ],
            },
            {
              cells: [
                '`bidirectional-controlled`',
                'Files go both ways once they are cleaned and checked for sensitive data. Somebody has to approve what goes down.',
              ],
            },
            {
              cells: [
                '`external-exchange`',
                'Files to and from partners are cleaned and checked for sensitive data. Somebody has to approve what goes to a lower marking.',
              ],
            },
          ],
        },
      },
      {
        id: 'make-or-change-a-policy',
        heading: 'Make or change a policy',
        paragraphs: [
          'Administrators have **New policy**, **Edit**, and **Reset** (policies that came with Gantry) or **Delete** (others). Both ask first. If a policy is deleted, transfers under it that wait can no longer be approved, and released ones can no longer be downloaded.',
          'A new policy starts as a copy of another one (**Start with the settings of**). Its name cannot be changed later.',
          'Directions, the highest classification, and more approvals also count for transfers that are waiting. Words, caveats, labels, and passwords count only for new ones. If a change makes the policy weaker, Gantry lists what is lost and asks first.',
        ],
        table: {
          headers: ['Part of the form', 'Settings, with the field of the API'],
          rows: [
            {
              cells: [
                '**From**, **To**',
                'Suggested when somebody sends a file (`source_domain`, `target_domain`). They limit nothing.',
              ],
            },
            {
              cells: [
                '**Which way files may go**',
                'Higher, lower, or the same classification (`allow_low_to_high`, `allow_high_to_low`, `allow_lateral`), and the **Highest classification of the destination** (`max_target_classification`)',
              ],
            },
            {
              cells: [
                '**Approval**',
                'Whether files that go down or up need it, how many people have to approve (`required_approvals`, 1 to 10), whether they have to look at the content first (`require_look_before_approval`), and whether administrators may release files against the policy (`allow_urgent_override`)',
              ],
            },
            {
              cells: [
                '**What has to be true of a file**',
                'It was cleaned (`require_cdr_before_release`), it has no sensitive data (`require_dlp_clean`), and it is not marked too high (`enforce_content_marking_match`)',
              ],
            },
            {
              cells: [
                '**Kinds of files**',
                'Which kinds may go through (`allowed_kinds`), such as PDF, documents, or pictures. Without a choice, all may. The content counts, and not the name, and every file in an archive, a mail, or a document has to be of an allowed kind too.',
              ],
            },
            {
              cells: [
                '**Signatures**',
                'Certificates that this policy trusts (`trusted_signers`), and whether only files with a trusted signature may go through (`require_signature`)',
              ],
            },
            {
              cells: [
                '**What holds a file for review**',
                '**Words and phrases** (`dirty_words`), **Caveats** (`blocked_caveats`), and what happens with **Files that Purview encrypted** (`rms_encrypted_policy`)',
              ],
            },
            {
              cells: [
                '**Security labels**',
                'Which marking a label of Microsoft Purview or STANAG 4774 stands for (`mip_label_map`). See Security labels.',
              ],
            },
            { cells: ['**Locked files**', 'Passwords to try (`decryption_passwords`), at most 32'] },
          ],
        },
      },
      {
        id: 'let-somebody-send-or-download-files',
        heading: 'Let somebody send or download files',
        paragraphs: [
          'A file that is marked higher than the lowest marking can only be shared after a transfer to a lower marking or to outside, which somebody else than its sender approved. Then a reviewer who did not send it opens the transfer under **Quarantine**, and clicks **Share with a partner**: the form has the file and its marking already. The share ends with that release at the latest, and at once if the release is taken back. If Gantry refuses to make a share, the reason stays in the form, and says what is missing.',
          'External share recipient page describes what the other side sees.',
        ],
        callout: {
          tone: 'info',
          title: 'You cannot approve what comes through your own share',
          body: 'What people send is a transfer under the `external-exchange` policy, with whoever created the share as its sponsor. So they cannot approve it themselves.',
        },
        steps: [
          { title: 'Say Who it is for, and give the share a Title (optional) that they see', body: '' },
          {
            title: 'Under They can, choose send files, download a file, or do both',
            body: 'For a download, enter the **SHA-256 of the file**, which has to be in Gantry. They see the name that a reviewer released, or else the one that it was submitted under. If Gantry knows no name that they may see, it is a number with the ending `.bin`. Fill in **Name that they see (optional)** for another one.',
          },
          {
            title: 'Choose the Marking of the file, or of what they send',
            body: 'People see it behind the link.',
          },
          { title: 'Choose the Gatekeeper profile that checks what they send', body: '' },
          {
            title: 'Set Hours until it expires (24 at first, at most 8,760) and How many files they can send, or How often it can be used (1 at first)',
            body: '',
          },
          {
            title: 'A Passphrase (optional) is a good idea',
            body: 'Send it another way than the link. After 10 wrong ones, the link ends, and you get a mail.',
          },
          { title: 'Set Days to keep files and Why they are kept', body: '' },
          {
            title: 'Click Create share, and then Copy link',
            body: 'Gantry does not keep the link, and cannot show it again.',
          },
        ],
      },
      {
        id: 'the-list',
        heading: 'The list',
        paragraphs: [
          '**All**, **Active**, and **Ended** narrow it. An entry says if the share has ended, with when and why, or is expired, used up, or stopped with the partner, what people can do with it, how often it was used, when it expires, and which files they sent. **Revoke** stops the link at once and for good.',
        ],
      },
      {
        id: 'files-they-sent',
        heading: 'Files they sent',
        paragraphs: [
          'Each file that came through a link is a transfer, even if the policy released it immediately. A click on its name opens it. Whoever made the link can download it, and somebody else has to approve it if it is held. The link goes on when a reviewer rejects one of the files.',
        ],
      },
      {
        id: 'stop-a-partner',
        heading: 'Stop a partner whose mailbox was taken over',
        paragraphs: [
          'For approvers and administrators. It stops links, uploads, transfers, held mails, downloads, watched folders, and mail from and to one partner, all at once. Nothing is deleted. Call the partner back on a number that you know before you do it.',
        ],
        steps: [
          { title: 'Open the tab External shares and click Stop a partner', body: '' },
          {
            title: 'Say who the partner is, and how to recognise them',
            body: 'By words in the names on links, transfers, and folders, and by their mail domains. A short word such as `Fairlight` also finds names that somebody typed in another way.',
          },
          {
            title: 'Read what it stops',
            body: 'The form counts it, and names the other partners whose links go on. Look whether yours is among them under another name.',
          },
          { title: 'Say why, and click Stop everything now', body: 'Reviewers and those with links for this partner get a mail.' },
          {
            title: 'Click What they got',
            body: 'For auditors and administrators. The report has each file, its marking, and when they downloaded it.',
          },
          {
            title: 'When all is well again, an administrator clicks Let them back in',
            body: 'Leave **End their links from before** ticked: whoever had the mailbox has these links too. Everything else works as before.',
          },
        ],
        callout: {
          tone: 'info',
          title: 'What it does not stop',
          body: 'Names and domains that you did not give, web traffic, and files that somebody sends without Gantry. Block the domain on your own mail server too.',
        },
      },
      {
        id: 'watched-folders',
        heading: 'Watched folders',
        paragraphs: [
          'For administrators. Gantry takes files from these folders by itself, checks them like any other transfer, and delivers what may leave. The table shows how many files each has handled and held, when it last ran, and what went wrong.',
        ],
      },
      {
        id: 'add-a-folder',
        heading: 'Add a folder',
        paragraphs: [
          '**Run now** takes up to 32 files at once, and says what became of each. The pencil opens the settings. Untick **Watch this folder** to pause it. The bin asks first (**Stop watching**): the settings are deleted, and files that are already in Gantry stay.',
          'Held files are in **Quarantine** too, with the submitter `connector:<id>`. Whoever last saved the folder, or ran it by hand, cannot approve them.',
          'SFTP and SMB servers, S3, Azure Blob, and SharePoint are set up through the API. They are in the same table, and keep their connection settings when you edit them here.',
        ],
        steps: [
          {
            title: 'Click Add folder and give it a Name',
            body: 'The ID is made from the name, and stays when the name changes.',
          },
          {
            title: 'Set Folder to watch, Released files go to, and Held files go to',
            body: 'They are below `<data-dir>/transfers/`, and none may be inside another or have `..` in it.',
          },
          {
            title: 'Choose the Transfer policy, the Gatekeeper profile, the Marking of the files, and the Marking where they go',
            body: '',
          },
          {
            title: 'Set Seconds between checks (30 at first, at least 5; folders are looked at every 10 seconds at most)',
            body: '',
          },
          {
            title: 'If something else empties the folder, untick Delete files from the folder once Gantry has them',
            body: '',
          },
          { title: 'Click Save', body: '' },
        ],
      },
      {
        id: 'api',
        heading: 'API',
        paragraphs: [
          '**Report**, for auditors and administrators, shows what went out to a partner in a period: the markings, who decided and why, the links, and whether the partner downloaded the file. **Spreadsheet (CSV)** and **Signed report** save it.',
          'Not in the console: receipts, the status of one transfer, and the monthly report (`/api/v4/transfer/quarantine/{id}/receipt`, `/api/v4/transfer/status/{id}`, `/api/v4/transfer/report/monthly`). The API reference has all fields and messages.',
        ],
        table: {
          headers: ['Method', 'Path', 'Used by'],
          rows: [
            { cells: ['GET', '`/api/v4/transfer/quarantine`, `/{id}`', 'The list, and a transfer from a link'] },
            { cells: ['GET', '`/api/v4/transfer/quarantine/{id}/content`', '**Look at the content**'] },
            { cells: ['POST', '`/api/v4/transfer/quarantine/{id}/review`', 'The decisions, **Take back**, **Put back for review**, **Call it off**, and **Send now**'] },
            { cells: ['GET', '`/api/v4/transfer/waiting`', 'The number in the menu, and **Overview**'] },
            { cells: ['GET', '`/api/v4/transfer/report`', '**Report**'] },
            { cells: ['GET', '`/api/v4/transfer/quarantine/{id}/download`', '**Download**'] },
            { cells: ['POST', '`/api/v4/transfer/submit`', '**Send file**'] },
            { cells: ['GET', '`/api/v4/transfer/checks`, `/{id}`', 'Files that are still being checked'] },
            { cells: ['GET, PUT, DELETE', '`/api/v4/transfer/policy`, `/{name}`', 'Policies'] },
            { cells: ['GET, POST, DELETE', '`/api/v4/shares`, `/{id}`', 'External shares'] },
            { cells: ['GET, PUT, DELETE', '`/api/v4/transfer/connectors`, `/{id}`', 'Watched folders'] },
            { cells: ['POST', '`/api/v4/transfer/connectors/{id}/run`', '**Run now**'] },
          ],
        },
      },
    ],
  },

  // ---------------------------------------------------------------------------
  // Console reference: External share recipient page
  // ---------------------------------------------------------------------------
  {
    slug: 'console-public-share',
    group: 'Console reference',
    title: 'External share page (/share/:token)',
    summary:
      'The public page an external party sees when they open a share link or dropbox created under Transfers → External shares. No Gantry account is needed; the link (and passphrase, if set) is the credential.',
    sections: [
      {
        id: 'purpose',
        heading: 'Purpose and access',
        paragraphs: [
          'The page runs outside the console shell and needs no session. Depending on the share’s mode the recipient can upload a file into Gantry, download the file shared with them, or both.',
        ],
        bullets: [
          'The token in the URL is the credential. The server stores only its SHA-256.',
          'The link must not be revoked, expired or used up, and its creator must still be an active user.',
          'For a download tied to a released transfer, that release must still be valid.',
          'If a passphrase was set, uploads and downloads need it (sent in the `X-Share-Passphrase` header). After 10 wrong passphrases the link is revoked automatically.',
          'Each file that arrives and each download uses up one use when the share has a limit. A file that is taken back gives its use back, as often as the link has uses.',
          'Gantry knows the browser again by a cookie. Only the browser that sent a file sees what became of it, and can take it back for 24 hours.',
        ],
      },
      {
        id: 'layout',
        heading: 'Layout',
        bullets: [
          'Theme toggle (top right), then the Gantry logo with "Gantry / File exchange".',
          'Loading: spinner and "Checking share link…".',
          'Unavailable: "Share link unavailable" and a reason.',
          'Share details: entity name and what the link is for (`You can send files`, `You can download a file`, `You can send and download files`); `Folder: <label>`; `Expires <timestamp>`, and `Files that you can still send: <n>` or `Uses remaining: <n>`; error box after a failed action; Available file with Download (read-only and read-write); Choose files and Upload file (write-only and read-write); What you sent from this browser.',
          'With a passphrase, the page first shows only "Passphrase needed", the field for it, and Continue. The rest comes after the right one.',
        ],
      },
      {
        id: 'controls',
        heading: 'Controls',
        table: {
          headers: ['Control', 'Values / default', 'What it does'],
          rows: [
            { cells: ['Theme toggle', 'Light', 'Switches theme for this browser.'] },
            {
              cells: [
                'Passphrase',
                'Empty; placeholder "From whoever sent you the link"',
                'Continue sends it, and the page shows what the link is for. It is then sent with each upload and download.',
              ],
            },
            {
              cells: [
                'Download',
                'Shows "Downloading…" while running',
                '`GET /api/v4/public/share/<token>/download`. The browser saves the file and the details reload. Failure: server message, else `Download failed (HTTP <status>)`.',
              ],
            },
            {
              cells: [
                'Choose files',
                'One or several',
                'Adds them to a list, from which each can be taken out again. Upload file is disabled until there is one, and if there are more than the link takes.',
              ],
            },
            {
              cells: [
                'Upload file',
                'Shows how much was sent, and then that the file is being checked',
                '`POST /api/v4/public/share/<token>/upload` for one file after another (multipart, 100 MiB limit). If the connection breaks off, the page asks whether the file has arrived. A file that is there already is not taken twice.',
              ],
            },
            {
              cells: [
                'Wrong file? Take it back',
                'For 24 hours, in the browser that sent it',
                'Nobody can download the file any more, whoever has a copy is asked by mail to delete it, and another file can be sent instead. `POST /api/v4/public/share/<token>/sent/<number>/withdraw`.',
              ],
            },
          ],
        },
      },
      {
        id: 'server-messages',
        heading: 'Server messages',
        table: {
          headers: ['Message', 'When'],
          rows: [
            { cells: ['`Share link not found or invalid`', 'Unknown token.'] },
            { cells: ['`Share link has been revoked`', 'Revoked by the sender or an administrator.'] },
            { cells: ['`Share link has expired`', 'Past its expiry time.'] },
            { cells: ['`Share link usage limit has been reached`', 'All uses consumed.'] },
            { cells: ['`Share link is no longer active`', 'The creator’s account is disabled or deleted.'] },
            {
              cells: [
                '`Underlying transfer release is no longer valid` / `Underlying transfer release has expired or been revoked`',
                'Download share tied to a release that is no longer approved.',
              ],
            },
            { cells: ['`This share link requires a valid X-Share-Passphrase header`', 'Passphrase missing (normally caught by the page).'] },
            { cells: ['`The passphrase is wrong. After 10 wrong ones in all, the link ends`', 'Wrong passphrase.'] },
            { cells: ['`Too many passphrase attempts; please wait before retrying`', 'Temporarily locked out.'] },
            { cells: ['`Share link has been revoked after repeated failed passphrase attempts`', 'After 10 wrong passphrases.'] },
            {
              cells: [
                '`This share link does not permit uploads` / `This share link does not permit downloads`',
                'Mode mismatch (normally not reachable from the page).',
              ],
            },
            { cells: ['`Share link has no file attached for download`', 'Read share with no file.'] },
            { cells: ['`Share link is revoked, expired, or usage limit has been reached`', 'Lost a race for the last use.'] },
            { cells: ['Multipart share upload requires a `bin` or `file` part', 'No file sent.'] },
          ],
        },
      },
      {
        id: 'receipt',
        heading: 'What you sent from this browser',
        paragraphs: [
          'Uploads are screened by the share’s Gatekeeper profile, the `external-exchange` transfer policy, content markings and decryption where applicable. A file is held for internal review when a required check blocks it or cannot finish, a reviewer must decide, decryption fails or the content requires a hold. Internal reviewers can see any limits on optional checks under **Transfers**. A file whose content recommends blocking is stored as `Rejected`, but the page still says that somebody has to look at it: the answer must not help anybody to find out what gets through. The uploader never receives the cleaned file.',
        ],
        table: {
          headers: ['Text', 'Meaning'],
          rows: [
            { cells: ['Arrived, and is being checked', 'The checks are not finished. The page can be closed.'] },
            { cells: ['Received and cleared', 'The recipient can receive the file under their policy. Optional checks may be incomplete.'] },
            { cells: ['Received. Somebody has to look at it first', 'It waits for a reviewer, or Gantry refused it. The number next to it, such as `tx-…`, is for questions.'] },
            { cells: ['Not accepted', 'A reviewer rejected it. Whoever made the link gets a mail with the reason.'] },
            { cells: ['Taken back', 'Whoever sent it, or somebody inside, took it back.'] },
          ],
        },
      },
      {
        id: 'flows',
        heading: 'User flows',
        steps: [
          {
            title: 'Open the link',
            body: 'Open the `/share/<token>` URL. "Checking share link…" is followed by the share details, or "Share link unavailable" with the server’s reason (or "This link is invalid, expired, or revoked.").',
          },
          {
            title: 'Upload to a dropbox',
            body: 'If the page asks for a passphrase, enter it and click Continue. Click Choose files, choose one or several, and click Upload file. Leave the page open until all are in the list under What you sent from this browser. If the connection breaks off, the page looks whether the file has arrived, and says whether you have to send it again. Wrong file? Take it back, and send the right one.',
          },
          {
            title: 'Download a shared file',
            body: 'If the page asks for a passphrase, enter it and click Continue. Check the name and the marking of the file, and click Download. The browser saves the file and Uses remaining refreshes. On failure the server message appears in the red box.',
          },
        ],
      },
      {
        id: 'passphrase-shares',
        heading: 'Passphrase-protected shares',
        paragraphs: [
          'Until the right passphrase is sent, the server does not say who the link is for, or what the file is called and how it is marked. Continue asks it again with the passphrase, which does not use the link up. After 10 wrong ones, the link ends, and whoever made it gets a mail.',
        ],
      },
      {
        id: 'states',
        heading: 'States',
        table: {
          headers: ['State', 'What is shown'],
          rows: [
            { cells: ['Loading', '"Checking share link…"'] },
            { cells: ['Error (load)', '"Share link unavailable" and the reason'] },
            { cells: ['Error (action)', 'Red box with the message'] },
            { cells: ['Uploading / downloading', '"Uploading…" / "Downloading…"; button disabled'] },
            { cells: ['Success (upload)', 'Receipt panel'] },
            { cells: ['Revoked, expired or used up', '"Share link unavailable"'] },
          ],
        },
      },
      {
        id: 'api',
        heading: 'Related API endpoints',
        paragraphs: ['All public; no session needed.'],
        bullets: [
          '`GET /api/v4/public/share/{token}`: share details. Identifying fields are blank unless a valid `X-Share-Passphrase` is sent.',
          '`POST /api/v4/public/share/{token}/upload`: upload (multipart `bin` or `file`, or a raw body); 100 MiB limit.',
          '`GET /api/v4/public/share/{token}/download`: download.',
        ],
      },
    ],
  },
];
