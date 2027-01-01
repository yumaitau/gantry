# Scanning Files Where They Are Stored

Gantry can go through an S3 bucket or an Azure container, and find

- **malware**, with the same engines that check files before a release, and
- **data spills**: files whose protective marking is higher than the store may hold, such as a SECRET document in a bucket for OFFICIAL.

It writes the verdict on each file as a tag, so that a policy of the bucket can keep people from files that are not clean. It can also move or delete what should not be there. Files stay in your storage; Gantry reads each one, scans it in memory, and keeps only what it found out.

- [Set up Amazon S3](#set-up-amazon-s3)
- [Set up Azure Blob Storage](#set-up-azure-blob-storage)
- [Add the store in Gantry](#add-the-store-in-gantry)
- [The tags, and what to do with them](#the-tags-and-what-to-do-with-them)
- [What happens to bad files](#what-happens-to-bad-files)
- [What is scanned, and when](#what-is-scanned-and-when)
- [Limits](#limits)

## Set up Amazon S3

Give the server, container, or pod that Gantry runs on a role with this policy. Replace `BUCKET`.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ListFiles",
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::BUCKET"
    },
    {
      "Sid": "ReadFilesAndWriteVerdicts",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:GetObjectVersion",
        "s3:GetObjectTagging",
        "s3:GetObjectVersionTagging",
        "s3:PutObjectTagging",
        "s3:PutObjectVersionTagging"
      ],
      "Resource": "arn:aws:s3:::BUCKET/*"
    },
    {
      "Sid": "OnlyToMoveOrDeleteFiles",
      "Effect": "Allow",
      "Action": ["s3:DeleteObject", "s3:PutObject"],
      "Resource": "arn:aws:s3:::BUCKET/*"
    }
  ]
}
```

- Leave out the last statement if Gantry only reports. To only move files, `s3:PutObject` can be limited to `arn:aws:s3:::BUCKET/gantry-quarantine/*`.
- For a bucket with a KMS key, add `kms:Decrypt`, and `kms:GenerateDataKey` to move files.
- Gantry finds the role of an ECS task, of an EKS pod (Pod Identity), and of an EC2 instance by itself. A container on EC2 reaches the metadata service only if the instance has a **metadata response hop limit** of 2.
- Without a role, use an access key: put the secret in an environment variable of Gantry that starts with `GANTRY_MFT_`, and enter the name of the variable and the access key ID in the console. S3-compatible services such as MinIO need this. The keys of a role are only ever used with Amazon S3.

## Set up Azure Blob Storage

Give the managed identity of the server or container the role **Storage Blob Data Owner** on the container. Azure lets no smaller built-in role write index tags. If Gantry is not to write tags, **Storage Blob Data Reader** is enough to report, and **Storage Blob Data Contributor** to move or delete.

```bash
az role assignment create --assignee "<principal ID of the identity>" \
  --role "Storage Blob Data Owner" \
  --scope "$(az storage account show --name ACCOUNT --query id --output tsv)/blobServices/default/containers/CONTAINER"
```

- Without a managed identity, put a key of the storage account or a SAS token in a `GANTRY_MFT_*` variable. A SAS token needs the permissions `rlt`, and `cwd` to move and delete files.
- Accounts with a hierarchical namespace (Data Lake Storage Gen2) have no index tags. Files there are scanned, and each entry says that the tag could not be written. Turn off **Write the verdict on each file** for them.
- The token of a managed identity is only sent to addresses of Azure Blob Storage.

## Add the store in Gantry

Open **Storage** and click **Add store** (administrators only).

1. Choose the kind, and enter the bucket and region, or the container and the address of the account.
2. Under **Signing in**, keep the role or managed identity of the server, or name the variable with the secret.
3. Choose the **Highest marking allowed**. It defaults to the lowest marking. A higher marking in a file counts as a data spill. The console lists levels. For a combined marking, an administrator sets the full `classification` using the [storage API](reference/API_REFERENCE.md#storage-scans). The console retains that value when you edit the store. For example, with the Australian marking scheme, a file marked `PROTECTED//AUSTEO` can pass that check in a store marked `PROTECTED//AUSTEO`. In a store marked only `PROTECTED`, the missing caveat holds the file even though its level is the same. This does not change the rules for transfers.
4. Click **Test connection**. Gantry lists the files, and looks at the first one and its tags. If the cloud refuses something, the message has its reason, such as `AccessDenied`.
5. Decide what happens to bad files. Start with **Leave it, and report it**, and look at what is found before you let Gantry move or delete files.
6. Save, and click **Scan now**. If you chose an interval, the first scan starts by itself within a minute.

The API does the same; see [Storage scans](reference/API_REFERENCE.md#storage-scans).

## The tags, and what to do with them

| Tag | Value |
| :--- | :--- |
| `gantry-verdict` | `clean`, `suspicious`, `malicious`, `spill`, or `not-scanned` |
| `gantry-scanned` | When, such as `2026-12-25T10:22:38Z` |

Other tags stay as they are. Both clouds allow ten on a file; if there is no room for two more, Gantry leaves the file untagged and says so.

It does not work the other way round: in both clouds, somebody who writes tags on a file replaces all that it has, and the verdict is gone. The file can then not be read by others until it is scanned again (**Rescan everything**). So set other tags when a file is uploaded, not later.

Allow readers access only to files tagged `clean`. **Turn on versioning** and verify that the store returns a version ID on reads. Gantry uses that ID to write the tags on the version it scanned. This closes the gap between reading a file and tagging a replacement.

When a listing has no version ID, Gantry looks up the current ID and checks the ETag before retrying a tag write. If the store returns no version ID, the rules depend on the service.

- **Azure Blob Storage** checks the file's ETag as part of the [tag write](https://learn.microsoft.com/en-us/rest/api/storageservices/specifying-conditional-headers-for-blob-service-operations). This requires service version `2025-11-05` or later. A replacement keeps its own tags. A refused write leaves the entry due for another attempt.
- **Unversioned S3** requires exclusive access to the key while scanning. Use a new key for each upload, or pause replacements and other tag writers until the scan ends. If you cannot do that, enable versioning. [PutObjectTagging](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectTagging.html) cannot check an ETag. Gantry serialises its own tag updates per key within one server and checks the ETag before and after writing. When a write cannot be verified, Gantry checks the current tags and ETag before removing its verdict and scan time. It retries cleanup once on error. Another writer can still replace the file or tags between the last check and the write. Readers could see a stale verdict, and a failed cleanup could leave it in place.

If a tag cannot be verified, restrict access, resolve the error, click **Rescan everything** and check the tags before restoring access.

**Nobody else may write these tags,** or whoever uploads malware can also call it clean.

### In a bucket policy

Replace `BUCKET`, `ACCOUNT`, and `GANTRY-ROLE`. Test it on a bucket without real users first: a `Deny` also applies to administrators.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadOnlyWhatIsClean",
      "Effect": "Deny",
      "Principal": "*",
      "Action": ["s3:GetObject", "s3:GetObjectVersion"],
      "Resource": "arn:aws:s3:::BUCKET/*",
      "Condition": {
        "StringNotEquals": { "s3:ExistingObjectTag/gantry-verdict": "clean" },
        "ArnNotEquals": { "aws:PrincipalArn": "arn:aws:iam::ACCOUNT:role/GANTRY-ROLE" }
      }
    },
    {
      "Sid": "OnlyGantryWritesVerdicts",
      "Effect": "Deny",
      "Principal": "*",
      "Action": [
        "s3:PutObject",
        "s3:PutObjectTagging",
        "s3:PutObjectVersionTagging"
      ],
      "Resource": "arn:aws:s3:::BUCKET/*",
      "Condition": {
        "ForAnyValue:StringLike": { "s3:RequestObjectTagKeys": "gantry-*" },
        "ArnNotEquals": { "aws:PrincipalArn": "arn:aws:iam::ACCOUNT:role/GANTRY-ROLE" }
      }
    }
  ]
}
```

### In Azure

Add this condition to the role assignments of the people and applications that read the container. It has to be on every assignment that lets them read. None of them should be **Storage Blob Data Owner**, because that role can write tags.

```text
(
 (
  !(ActionMatches{'Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read'} AND NOT SubOperationMatches{'Blob.List'})
 )
 OR
 (
  @Resource[Microsoft.Storage/storageAccounts/blobServices/containers/blobs/tags:gantry-verdict<$key_case_sensitive$>] StringEquals 'clean'
 )
)
```

## What happens to bad files

| | Malware | Data spill |
| :--- | :--- | :--- |
| **Leave it, and report it** | yes | yes |
| **Move it to quarantine** | yes | yes |
| **Delete it** | yes | no |
| Copy in Gantry | as a submission, with an alert | none, because that would be another spill |

- **Quarantine** is a folder in the same store, `gantry-quarantine` unless you choose another. The file goes to `gantry-quarantine/<time>/<its name>`. Nothing in there is scanned. Keep everybody else out of that folder; the bucket policy above already keeps them from reading what is in it.
- **Deleting** needs a copy in Gantry. If there is none, because the copy could not be stored or the file is also a spill, it is moved to quarantine.
- Gantry moves and deletes exactly the content that it scanned. A replacement with a different ETag stays in place for the next run. See [the limits of tagging without version IDs](#the-tags-and-what-to-do-with-them).
- In a bucket with versions, S3 keeps the deleted version. Remove it yourself, or with a lifecycle rule.
- Each finding is in the audit log as `storage.finding`, and goes to the SIEM. The SIEM gets the SHA-256 and the name of the store, but not the name of the file.
- For a spill, the console shows where the file is and what marking it has, but only to people with clearance for that marking. Others see how many files are hidden from them. Follow your agency's incident process, and see [Removing a file that should not be here](ADMIN_GUIDE.md#3-removing-a-file-that-should-not-be-here-data-spill) if copies got into Gantry another way.

## What is scanned, and when

- **New and changed files,** each time the interval is over. A file counts as changed if its ETag or time did.
- **Unchanged files** after 30 days, unless you choose otherwise, because more malware is known by then. **Rescan everything** does it now.
- If you change the highest marking allowed, all files are looked at again. If you change what happens to bad files, those that were found before are too.
- A run that is interrupted, for example by a restart, goes on where it was. One that somebody stopped waits until somebody resumes it.
- Archives, emails, and documents are opened, and what is in them is checked too. Markings are read as they are for transfers, with the Purview labels that your transfer policies map.
- Cloud lookups such as VirusTotal are not used, because they would send something about every file outside.

**Not scanned** means that Gantry cannot vouch for a file: it is larger than the limit (100 MiB, unless [`--max-file-mib`](reference/CONFIGURATION.md) says otherwise), locked with a password, could not be read, an engine did not answer, it got on the badlist during the scan, or no antivirus is set up and nobody has [agreed to work without one](reference/CONFIGURATION.md#working-without-an-antivirus). The entry says why. If the cause was not the file, the next run tries again.

**When the marking check cannot finish**, a low malware score is insufficient for `clean`. Gantry shows **Not scanned** and writes `not-scanned` if **Write the verdict on each file** is on (the default) and the store accepts the write. A suspicious or malicious result or a confirmed spill still counts. A marking hold alone does not move or delete a file.

- If a worker was busy or stopped, the next run tries again. For an unknown label, an administrator can [map it in a transfer policy](SECURITY_LABELS.md) and click **Scan now**. Unmapped labels are checked again on every run.
- A file that is rights-protected, unreadable by the parser, nested too deeply, over a limit or missing a required caveat stays held. Gantry waits for a change, a scheduled rescan or **Rescan everything**. The default for **Scan unchanged files again** is 30 days. A value of zero disables periodic rescans of unchanged files.
- Gantry keeps a confirmed spill and its access restrictions if marking inspection fails on the same content. An incomplete malware check also preserves an earlier malware finding unless the file has been cleared. When a download fails, a matching listed version with an ETag lets Gantry retain previous findings and retry. It does not copy a clean verdict or act on bytes it could not fetch.
- A completed malware check replaces the earlier malware decision independently of the marking check. For example, if the engines now clear a file but a label is unknown, it stays **Not scanned** and the previous malware result does not trigger deletion.

**After upgrading**, the next run rechecks earlier clean results with an inspection note, even if periodic rescans are off. A `No tag:` note alone needs only another attempt to write the tags. Installing the update does not start a scan. The console defaults to hourly scans. Omitting `interval_minutes` in the API defaults to manual scans. For manual scans, an administrator must click **Scan now**. Use **Rescan everything** to refresh all earlier results and tags. Check for errors before relying on access rules.

![Storage with a confirmed spill, a file awaiting inspection and a clean file](assets/screenshots/20-storage.png)

*Example with fictional files. The line under the file name explains why a file has not been scanned.*

**Did you scan a store while Gantry had no antivirus?** The next ordinary run retries files held for lack of antivirus, even when an earlier malware finding was retained and **Scan unchanged files again** is zero. If you allowed scans without antivirus, click **Rescan everything** once antivirus is available to refresh those results too.

## Limits

- One run reads up to four files of a store at the same time, and files of all stores together up to 128 MiB. Plan for roughly the time that it takes to download the store once.
- The clouds charge for requests and for traffic that leaves a region. Each new file takes about five requests with tags. Run Gantry in the same region, and in AWS use a gateway endpoint for S3.
- Files show up when the interval is over, not at the moment of the upload. The policies above keep people from reading them until then.
- Object names with `.` or `..` between slashes are not read, because such an address can lead to another file. They are listed as not scanned.
