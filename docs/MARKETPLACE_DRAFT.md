# Container listing draft for internal review

No listing has been submitted. This draft describes the single-server release. Publication requires a separate decision.

## Short description

Gantry checks files before they move between organisations or networks. Run it on your own infrastructure, rebuild supported files and hold transfers for review. The software is free and support is optional.

## Long description

Accept files from partners, inspect them under a transfer policy and record what was released. Gantry can rebuild supported documents, check content against sensitive-data rules and apply Australian protective markings. Reviewers can examine held transfers and recipients can check a signed release receipt.

Run a single Linux server with persistent storage. The project supplies an image for AMD64 and ARM64, a Helm chart and offline installation bundles. The operator manages networking, certificates, backups, restore tests and connected antivirus services. Check [supported formats](reference/console/policies.md), [deployment options](LINUX_AND_OFFLINE.md) and [operating limits](ENTERPRISE_READINESS_AUDIT.md) before choosing a route. Gantry does not provide active-active clustering, shared customer tenancy or automatic execution of incoming programs in a sandbox.

Gantry is [free software under Apache 2.0](OPEN_SOURCE.md). Infrastructure and third-party services may cost extra. Use the [community support guide](../SUPPORT.md) for questions and the [private reporting process](../SECURITY.md) for security concerns. Contact [Yuma IT](https://yumait.com.au) separately for optional onboarding, integration, configuration and upgrade assistance. Response commitments depend on the support agreement.

## AWS Marketplace preparation checklist

**Publication blocker.** The [container security requirements](https://docs.aws.amazon.com/marketplace/latest/userguide/container-product-policies.html) prohibit password authentication in services inside the container. Gantry supports local password accounts. Adding federated sign-in does not remove this capability. Confirm eligibility and obtain a separate product decision before proceeding. Preserve the supported recovery path.

- [ ] Review [seller onboarding and container delivery](https://docs.aws.amazon.com/marketplace/latest/userguide/container-product-getting-started.html) with the owner. Agree on a free offer, licensing, regions, support contact and approved copy. Replace relative links with public release-specific links before submission.
- [ ] Select a tested [release](RELEASES.md). Record tag, commit, image digest per architecture, chart version, component list, checksums and signature verification. The current public image is `ghcr.io/yumaitau/gantry`. It is not a Marketplace distribution.
- [ ] For a future approved submission, use Marketplace-managed Amazon ECR repositories for the chart and every referenced image. Keep references in [chart values](../packaging/helm/gantry/values.yaml). Check every rendered resource for regional image substitution. Validate the [chart](../packaging/helm/gantry/Chart.yaml) with Helm lint and template checks.
- [ ] Review the image, base system and dependencies for unsupported software, known vulnerabilities, embedded credentials and malware. Document permissions, network destinations, storage, ports and resource needs. Resolve findings before requesting review.
- [ ] Write buyer instructions for one replica, persistent storage, setup, access, health checks, log collection, backup, restore, upgrade, rollback and removal. Test from a clean account only after separate approval. Record which architectures and delivery methods actually passed.
- [ ] Follow the [version submission process](https://docs.aws.amazon.com/marketplace/latest/userguide/container-add-version.html) for each new version. Keep versioned references, release notes, compatibility and rollback instructions together. Review scan results and complete restricted testing before requesting public availability.

Microsoft Marketplace is a later, separate assessment. No cloud resources, pricing decisions or publication are part of this draft.
