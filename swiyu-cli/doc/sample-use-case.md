# Using `swiyu-cli` to onboard a SWIYU issuer

kacon gmbh is a small Swiss consulting company that runs courses on IT architecture. Until now, students have received a paper confirmation of attendance at the end of each course. Going forward, kacon gmbh wants to hand them a verifiable credential in the Swiss Trust Infrastructure (SWIYU) instead.

This tutorial walks through that onboarding end-to-end with `swiyu-cli` against the SWIYU Sandbox (Public Beta, `*.swiyu-int.admin.ch`). If you are setting up your own organisation as an issuer or verifier, the same steps apply.

## The registries in the SWIYU ecosystem

1. **Base Registry**

   Stores organisational metadata about registered participants — legal name, language preference, contact details — each identified by a unique **Business Partner ID** (a UUID). The Base Registry is the source of truth for *who* is on SWIYU.

   *In this tutorial:* kacon gmbh is registered as a participant here and assigned a Business Partner ID (later referred to as `SWIYU_PARTNER_ID`).

2. **Identifier Registry**

   Stores DID logs — the public, append-only history of every registered DID. This is where DIDs *live*. Each DID log sits in an identifier entry of the business partner, which the SWIYU cookbook and portal call a **DID space**.

   *In this tutorial:* the DID we create with `swiyu-cli did create` is published here, together with later log entries from key rotations and the eventual deactivation.

3. **Trust Registry**

   Stores **identity trust statements** (Trust Protocol 2.0) — signed JWTs, issued by SWIYU, that bind a DID to organisational identity (entity name, state-actor flag, registry identifiers such as the Swiss UID, status-list pointer for revocation). Verifiers consult it to decide whether a given DID belongs to a participant SWIYU vouches for.

   *In this tutorial:* after the trust onboarding, an identity trust statement linking kacon gmbh's DID to kacon gmbh is published here.

4. **Status List Registry**

   Stores **status lists** — used by issuers to revoke previously-issued credentials or trust statements, and by verifiers to confirm an item is still valid.

   *In this tutorial:* the trust statement that SWIYU issues for kacon gmbh's DID points into a SWIYU-managed status list here — that is how revocation of the trust statement would be signalled. Later on, once kacon gmbh starts issuing verifiable credentials to its students, kacon gmbh will publish its own status lists in this registry to be able to revoke individual credentials.

The following diagram shows how a business entity, its DID spaces, the DIDs and their DID logs relate to each other:

![Data model: business entity, DID space, DID and DID log](data-model.svg)

## Becoming a business partner in SWIYU

kacon gmbh first has to become a registered **business partner** (also called *business entity*) in the SWIYU ecosystem. The [SWIYU Service Portal][service-portal] guides through the onboarding; the API part is described in the cookbook [Onboarding the swiyu Base & Trust Registry][swiyu-onboarding]. There are three major steps:

1. **Register kacon gmbh in the SWIYU Base Registry.**
   * Outcome:
     * kacon gmbh has a **swiyu profile** in the SWIYU Service Portal and is registered in the SWIYU Base Registry.
     * kacon gmbh is assigned a unique **Business Partner ID** (a UUID; referred to as `SWIYU_PARTNER_ID` in the rest of this tutorial).

2. **Get API keys to access the SWIYU APIs.**
   * Outcome:
     * kacon gmbh's application is subscribed to the SWIYU APIs it needs (identifier registry and trust registry).
     * kacon gmbh holds the credentials (customer key, customer secret, bootstrap refresh token) that `swiyu-cli` uses to call these APIs.

3. **Register kacon gmbh in the SWIYU Trust Registry.**
   * Outcome:
     * kacon gmbh is registered in the SWIYU Trust Registry under a specific DID; its swiyu profile is *Verifiziert* (verified).
     * SWIYU issued an **identity trust statement** vouching that this DID identifies kacon gmbh (or: that kacon gmbh controls this DID).

## Register kacon gmbh in the SWIYU Base Registry

Registration is done manually. It starts in the [ePortal] of the Swiss Confederation and continues in the [SWIYU Service Portal][service-portal], where kacon gmbh gets a **swiyu profile**. Creating the profile also creates the business partner and its **Business Partner ID** (the portal calls it *Geschäftspartner-ID*). The person who registers kacon gmbh needs a digital identity that ePortal accepts; in this tutorial we use an [AGOV][agov] identity. One ePortal account can hold at most 50 business partners.

The portal labels below are those of the German user interface; an English translation follows in parentheses.

1. Log in to the [ePortal] with the AGOV identity, search for the service **swiyu Trust Infrastructure** and open it. ePortal forwards you to the SWIYU Service Portal, which shows the *Admin-Übersicht* (admin overview): a list of the swiyu profiles of your account with their Business Partner ID and status.
2. Click **Neues swiyu Profil hinzufügen** (add new swiyu profile). A wizard with three steps opens.
3. Step *Dienste auswählen* (select services):
   * Under *Wählen Sie Ihre Umgebung* (choose your environment), select **Testumgebung** (test environment). During the Public Beta, *Produktivumgebung* (production environment) is not available.
   * Click **Weiter** (next). Under *Wählen Sie Ihren swiyu Zugang* (choose your swiyu access), select **Testzugang zum Ausprobieren** (test access), the only option. It is free of charge; its configuration cannot be transferred to production.
   * Click **Weiter zur Profilerstellung** (continue to profile creation).
4. Step *Profil erstellen* (create profile):
   * Under *Welche Kategorie trifft auf Sie zu?* (which category applies to you?), select **Unternehmen, Vereine und Stiftungen** (companies, associations and foundations). *Behörden und Verwaltung* (authorities and administration) is meant for public bodies. *Privatpersonen und Einzelunternehmen* (private persons and sole proprietorships) is currently not available.
   * Fill in *Angaben zur Organisation* (organisation): Swiss UID (optional, but needed later to become a verified issuer), name of the organisation, street and number, postcode, city and country.
   * Fill in *Kontakt* (contact person): first names, last names, phone (format `+41…`), email and correspondence language.
   * Confirm that the data is correct, accept the terms of use and the privacy policy, and click **Profil anlegen und weiter** (create profile and continue). This creates the swiyu profile.
5. Step *Übergabe an Entwicklung* (handover to development): the page *Grundlegende technische Einrichtung* (basic technical setup) asks how to set up the profile's first DID. Select **Einrichtung selbst vornehmen** (do the setup yourself). The page then lists the setup steps (subscribe to the SWIYU APIs, create a DID log, upload it) and the parameters you need: the Identifier Registry API URL (labelled *API-URL Base Registry*) and the Business Partner ID. In this tutorial, `swiyu-cli` creates and uploads the DID log. Don't rely on the portal for the DID spaces: right after the profile is created, the Identifier Registry already holds one empty DID space for it, but the portal shows no DID space ID here, and the profile overview reports *NaN freie DID-Spaces verfügbar*. `swiyu-cli did spaces` shows the DID spaces as the registry has them (see [Create a DID for kacon gmbh](#create-a-did-for-kacon-gmbh)).
6. Click **Weiter**. The page *Registrierung abgeschlossen* (registration complete) confirms that the swiyu profile with its Business Partner ID has been created. Click **Zur Administrationsübersicht** (to the admin overview).

The admin overview now lists the new swiyu profile kacon gmbh with its Business Partner ID (e.g. `ffcc6286-46fd-4a13-97b5-d7392d74dcca`) and the status *Nicht verifiziert* (not verified). The status changes to *Verifiziert* (verified) after the trust onboarding further below. Write down the Business Partner ID, we will use it in later steps. It is also shown in the top-right corner of the API self-service portal.

## Get API keys to access the SWIYU APIs

Follow section 2 *Subscribe to Swiyu Trust Infrastructure APIs* of the cookbook [Onboarding the swiyu Base & Trust Registry][swiyu-onboarding]: in the [API self-service portal][api-selfservice], select the business partner kacon gmbh and subscribe an application to the identifier registry API (`swiyucorebusiness_identifier`) and, for the trust onboarding later on, to the trust registry API (`swiyucorebusiness_trust`). The cookbook also lists the status registry API (`swiyucorebusiness_status`), which `swiyu-cli` does not use yet. Of the credentials you obtain, you need the **customer key**, the **customer secret**, and the **bootstrap refresh token**. `swiyu-cli` exchanges the refresh token for a short-lived access token and keeps the rotated refresh token in its token cache (`~/.swiyu-cli/tokens.json`), so you do not paste an access token by hand. Save these and treat the secret and refresh token as secrets.

## Configure `swiyu-cli`

* in the repository, copy `swiyu-cli/.env.example` to `swiyu-cli/.env`
* edit `.env` and fill in `SWIYU_PARTNER_ID` and the credentials `SWIYU_CUSTOMER_KEY`, `SWIYU_CUSTOMER_SECRET`, and `SWIYU_BOOTSTRAP_REFRESH_TOKEN` from the previous steps (the names follow the SWIYU onboarding cookbook; `.env.example` explains the API-specific sets that override them)
* the URLs of the Sandbox (Public Beta) — `SWIYU_TOKEN_URL`, the identifier and trust registry URLs — and the DIDs of the SWIYU trust statement issuer (`SWIYU_TRUST_ISSUER_DID`) and of the SWIYU public transparency statement issuer (`SWIYU_TRANSPARENCY_ISSUER_DID`) are already filled in

If you work with `direnv`, it automatically populates environment variables from `.env`. Otherwise, load `.env` manually. `.env` sets plain shell variables; `set -a` exports them, so that `swiyu-cli` sees them:

```bash
set -a; source swiyu-cli/.env; set +a
```

## Create a DID for kacon gmbh

We have to create a DID that we can bind to the business partner kacon gmbh. The Sandbox (Public Beta) uses `did:webvh` 1.0 in the Swiss profile, which is what `swiyu-cli did create` produces.

The DID is published into a DID space of the business partner. The Identifier Registry creates one empty DID space together with the swiyu profile, so no extra step is needed for the first DID: `swiyu-cli did create` uses the oldest DID space that holds no DID yet (or the one given with `--entry-id`). For further DIDs, `swiyu-cli did create --allocate` creates a new DID space first; each new DID space counts against the business partner's DID quota.

Let's check that the new swiyu profile came with an empty DID space:

```bash
# list the DID spaces of the business partner
swiyu-cli did spaces
```

Output:

```
DID-SPACE                             STATUS           CREATED                      DID
17d4baef-47ac-4193-913d-f8a36ec901e3  NOT_INITIALIZED  2026-12-17T10:21:57.979604Z  -

1 of 1 DID space(s) hold no DID yet (NOT_INITIALIZED); `did create` uses the oldest of them.
```

A DID space is `NOT_INITIALIZED` until a DID log is uploaded to it, and `INITIALIZED` from then on; once the DID is deactivated, it becomes `USER_DEACTIVATED` (see [Deactivating a DID](#deactivating-a-did)). Each DID space holds exactly one DID: its ID becomes the last segment of the DID.

> [!NOTE]
> To keep things simple, this tutorial creates the DID without *key pre-rotation* ([What's that?](#what-is-key-pre-rotation)). Key pre-rotation protects a DID from being taken over with a stolen key; the Swiss profile recommends it.

```bash
# create a new DID in the DID space that came with the swiyu profile
swiyu-cli did create
```

Output:

```
Generated DID: did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
Saved DID log entry: did.jsonl
Keystore hash: 2dfda5c58926
Published to registry: https://identifier-reg.trust-infra.swiyu-int.admin.ch/api/v1/did/17d4baef-47ac-4193-913d-f8a36ec901e3
```

The last path segment of the DID, `17d4baef-47ac-4193-913d-f8a36ec901e3`, is the ID of the DID space the DID was published into.

Three key pairs are associated with the generated DID. `swiyu-cli` generated them and stored them in the `swiyu-cli` keystore (`~/.swiyu-cli/keys` by default; override with `--keystore` or `SWIYU_CLI_KEYSTORE`). You can look them up:

> [!CAUTION]
> The `swiyu-cli` keystore writes private keys to disk **unencrypted** (PEM files in the keystore directory). This is fine for development against the SWIYU Sandbox (Public Beta), but **do not use `swiyu-cli` for production keys**.

```bash
# list the entries in the key store; includes the entry for the DID we just generated
swiyu-cli key list
```

Output (shortened to the entry for our DID):

```
2dfda5c58926  did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
```

```bash
# show the public keys associated with the DID
swiyu-cli key show --did 2dfda5c58926
# or:
swiyu-cli key show --did did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
```

This lists the three public keys associated with the DID:

```
# authorized
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAmVHQpNxPOW7usBKHWFFF6hvaCy40oPMtJNyMCptqAAY=
-----END PUBLIC KEY-----

# authentication
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErlUQ3H8gL+S0tXEgu4HrOFSrU6Pn
QZMf+7PU+6dyELRWai18pIV3+GAPbHzxeKV/Xv49DURCgOGerL5GkQPx0A==
-----END PUBLIC KEY-----

# assertion
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEEYJxac+VJQjMF/+d7JJuM8HLC1Gb
4RGLzHeCIM7XBTz9U9/uXD4VwFBpxqH+E5Zpnuayhvc5oiIM+JmyzWB+MQ==
-----END PUBLIC KEY-----
```

The DID is also registered in the SWIYU Identifier Registry. `swiyu-cli` created a DID log for the DID and populated it with a genesis entry. We can fetch the DID log from the Identifier Registry:

```bash
swiyu-cli didlog list --did did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
```

Output:

```
DID:            did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
Keystore hash:  2dfda5c58926

VERSION-ID                                        VERSION-TIME          DEACTIVATED
1-QmaXEEJg52JqbX8uWQk8meyxy8qgBcEXNCDi6MuoMAaLJu  2026-12-17T10:43:46Z  no
```

There is currently only the initial DID log entry for our DID. The line `Keystore hash:  2dfda5c58926` tells us that our `swiyu-cli` keystore manages the key pairs for this DID under that hash.

Let's have a closer look at the first DID log entry:

```bash
# show the first entry in the DID log for this DID
swiyu-cli didlog entry \
    --did did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3 \
    --at 1
```

Output (after the header line `# entry 1 — 1-QmaXEEJg52JqbX8uWQk8meyxy8qgBcEXNCDi6MuoMAaLJu`):

```json
{
  "parameters": {
    "method": "did:webvh:1.0",
    "portable": false,
    "scid": "QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d",
    "updateKeys": [
      "z6MkpmknF39gGYJyNv8JTJF513ZnUwak9BX6HveJkicV9GwF"
    ]
  },
  "proof": [
    {
      "created": "2026-12-17T10:43:46Z",
      "cryptosuite": "eddsa-jcs-2022",
      "proofPurpose": "assertionMethod",
      "proofValue": "z3EXG5jzLGehwvgdmQEvAnjDEweZVPbTEPEBadFaRiTVQCjYrPJgagLaT98A6zGennPCM7a6ababGxWjJNMoWCB9E",
      "type": "DataIntegrityProof",
      "verificationMethod": "did:key:z6MkpmknF39gGYJyNv8JTJF513ZnUwak9BX6HveJkicV9GwF#z6MkpmknF39gGYJyNv8JTJF513ZnUwak9BX6HveJkicV9GwF"
    }
  ],
  "state": {
    "assertionMethod": [
      "did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3#assert-key-01"
    ],
    "authentication": [
      "did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3#auth-key-01"
    ],
    "id": "did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3",
    "profile_version": "swiss-profile-anchor:1.0.0",
    "verificationMethod": [
      {
        "controller": "did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3",
        "id": "did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3#auth-key-01",
        "publicKeyJwk": {
          "crv": "P-256",
          "kid": "auth-key-01",
          "kty": "EC",
          "x": "rlUQ3H8gL-S0tXEgu4HrOFSrU6PnQZMf-7PU-6dyELQ",
          "y": "VmotfKSFd_hgD2x88Xilf17-PQ1EQoDhnqy-RpED8dA"
        },
        "type": "JsonWebKey2020"
      },
      {
        "controller": "did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3",
        "id": "did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3#assert-key-01",
        "publicKeyJwk": {
          "crv": "P-256",
          "kid": "assert-key-01",
          "kty": "EC",
          "x": "EYJxac-VJQjMF_-d7JJuM8HLC1Gb4RGLzHeCIM7XBTw",
          "y": "_VPf7lw-FcBQacah_hOWaZ7msob3OaIiDPiZss1gfjE"
        },
        "type": "JsonWebKey2020"
      }
    ]
  },
  "versionId": "1-QmaXEEJg52JqbX8uWQk8meyxy8qgBcEXNCDi6MuoMAaLJu",
  "versionTime": "2026-12-17T10:43:46Z"
}
```

A `did:webvh` 1.0 log entry is a JSON object: `parameters` carries the DID method and the update keys, `state` is the DID document, and `proof` is the signature over the entry. `profile_version` marks the entry as following the Swiss profile.

The three public keys we previously found in the `swiyu-cli` keystore are also present in this DID log entry:

* The key with role `authorized` is the update key in `parameters.updateKeys`, and the one referenced by the proof's `verificationMethod`:

```json
"verificationMethod": "did:key:z6MkpmknF39gGYJyNv8JTJF513ZnUwak9BX6HveJkicV9GwF#z6MkpmknF39gGYJyNv8JTJF513ZnUwak9BX6HveJkicV9GwF"
```

* The key with role `authentication`:

```json
"publicKeyJwk": {
  "crv": "P-256",
  "kid": "auth-key-01",
  "kty": "EC",
  "x": "rlUQ3H8gL-S0tXEgu4HrOFSrU6PnQZMf-7PU-6dyELQ",
  "y": "VmotfKSFd_hgD2x88Xilf17-PQ1EQoDhnqy-RpED8dA"
}
```

* The key with role `assertion`:

```json
"publicKeyJwk": {
  "crv": "P-256",
  "kid": "assert-key-01",
  "kty": "EC",
  "x": "EYJxac-VJQjMF_-d7JJuM8HLC1Gb4RGLzHeCIM7XBTw",
  "y": "_VPf7lw-FcBQacah_hOWaZ7msob3OaIiDPiZss1gfjE"
}
```

The DID log in the SWIYU Identifier Registry is public. Any verifier who knows our DID can fetch the log and extract the public keys to verify signatures generated with the corresponding private keys.

## Associate the DID with the business partner kacon gmbh

The DID we generated is not yet associated with the business partner kacon gmbh. Neither the DID itself nor the DID's log mentions the name (kacon gmbh) or the **Business Partner ID** (`ffcc6286-46fd-4a13-97b5-d7392d74dcca`).

To bind the DID to the business partner kacon gmbh, SWIYU has to publish an identity trust statement for it in the SWIYU Trust Registry. Before the trust onboarding, there is no such statement:

```bash
# look up the SWIYU trust granted to our DID
swiyu-cli trust lookup \
    --did did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
```

Output (on stderr; the command exits with code 1 when there are no statements):

```
no trust statements found for did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3 (searched: identity, verification-query, verification-authorization, issuance-authorization)
```

### Trust onboarding

The trust onboarding is an application for an entry in the Trust Registry. It is split between the [SWIYU Service Portal][service-portal] and `swiyu-cli`: the portal collects the application, `swiyu-cli` proves that kacon gmbh controls the DID. As before, the portal labels are those of the German user interface, with an English translation in parentheses.

In the Service Portal, open the swiyu profile kacon gmbh from the *Admin-Übersicht* and click **Verifizierung starten** (start verification) on the card *Profil verifizieren* (verify profile). The page *Verifizierung für das Vertrauensregister* (verification for the Trust Registry) gives an overview of the five steps of the application. Click **Antrag starten** (start application). This starts a period of 90 days; incomplete applications are deleted after it.

1. *Angaben* (details): check the organisation data taken over from the swiyu profile; it must match the entry in the commercial register (*Handelsregister*) and the UID register. Enter the contact person and the authorised signatories (*Zeichnungsberechtigte*): choose the signing rule (*Unterschriftenregelung*), for kacon gmbh **Einzelunterschrift** (sole signature), and fill in the signatory, for example with **Gleich wie Kontaktperson** (same as contact person). Accept the terms of use and the privacy policy and click **Speichern und weiter** (save and continue).
2. *DID-Auswahl* (DID selection): select the DID created above. Only DIDs uploaded to the Identifier Registry are listed. A proof of possession is needed for every selected DID. Click **Speichern und weiter**.
3. *Dokumente* (documents): click **Willensäusserung herunterladen** (download declaration of intent). The portal generates a PDF with the organisation, the selected DIDs and the signatory. The authorised signatories sign it with a qualified electronic signature or a regulated electronic seal; in the Sandbox (Public Beta) it can be uploaded without a signature. Upload the PDF and click **Speichern und weiter**.
4. *Besitznachweis* (proof of possession; [What's that?](#what-is-a-proof-of-possession-pop)): select **Einrichtung selbst vornehmen** (do the setup yourself) and click **Weiter**. Now run `swiyu-cli trust onboard` (see below). Leave the page open; don't submit the application yet.
5. Once the portal shows *Davon verifiziert: 1 DID(s)* (of which verified) and *Alle Besitznachweise erhalten* (all proofs of possession received), click **Antrag verbindlich einreichen** (submit the application bindingly).

`swiyu-cli trust onboard` does the proof of possession of step 4. For every DID selected in the application, it fetches a challenge (a nonce) from the Trust Registry, signs a proof of possession with the DID's assertion key from the `swiyu-cli` keystore, and submits all proofs in one request (see [What is a Proof of Possession (PoP)?](#what-is-a-proof-of-possession-pop) in the appendix). A proof of possession is valid for 24 hours, so the proofs have to be submitted within a day of creating them; `swiyu-cli` creates and submits them in one run. It authenticates with the trust registry credentials (`swiyucorebusiness_trust` subscription).

To check what `swiyu-cli` would do without submitting anything, start with a dry run. It fetches the challenges and creates the proofs of possession, but does not submit them:

```bash
swiyu-cli trust onboard --dry-run
```

Output:

```
DIDs in the trust onboarding submission:
  NOT_SUPPLIED  did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
Dry run: created 1 proof(s) of possession; nothing was submitted.
```

`NOT_SUPPLIED` means the Trust Registry has not yet received a proof of possession for this DID. Now submit the proofs:

```bash
swiyu-cli trust onboard
```

Output:

```
DIDs in the trust onboarding submission:
  NOT_SUPPLIED  did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
Submitted 1 proof(s) of possession:
  VALID         did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3 (verified 2026-12-17T10:58:22.369086Z)
Submission 2ad25911-2963-44e0-b261-c9a89fa20e13: UNSUBMITTED
Next step: submit the application in the SWIYU Service Portal. Accepting the proofs of possession does not submit it.
```

The Trust Registry verified the proof of possession (`VALID`). The submission ID is the ID of the application in the Service Portal; the application itself is still `UNSUBMITTED` until it is submitted in the portal (step 5). The profile overview in the portal now reports that all proofs of possession were registered; continue the application with **Verifizierung fortsetzen** (continue verification) and submit it.

In the Sandbox (Public Beta), the application is checked automatically. The portal confirms right away with *Überprüfung erfolgreich abgeschlossen* (verification completed successfully): kacon gmbh is entered in the Trust Registry, and the swiyu profile's status changes to *Verifiziert*. The identity trust statement is published within seconds.

### Looking up and verifying the trust statement

Once the trust statement is published, `trust lookup` shows it:

```bash
# look up whether the DID is bound to a business partner
swiyu-cli trust lookup \
    --did did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
```

Output:

```
Trust registry statements for did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3

Identity trust statements (1)

#1  identity trust statement (swiss-profile-trust:1.0.0)
  issuer:             did:webvh:QmdVPcfEJgvQAJKEjaTWAhskT1kc59KZQiXNenqHBB7iH5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:4c131dc4-ced1-454b-bbd4-9401c7512e37
  signing key:        did:webvh:QmdVPcfEJgvQAJKEjaTWAhskT1kc59KZQiXNenqHBB7iH5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:4c131dc4-ced1-454b-bbd4-9401c7512e37#trust-statement-issuer-int-prod-assertion-01
  subject:            did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
  id (jti):           a0ff1ee0-d3c3-4288-a670-a6c414e8fde3
  iat (issued at):    2026-12-17T10:59:05Z
  nbf (not before):   2026-12-17T10:59:05Z
  exp (expires):      2027-06-17T09:59:05Z
  entity name:        kacon gmbh
  state actor:        no
  registry ids:       UID CHE-325.059.057
  status:             idx=1902
                      https://status-reg.trust-infra.swiyu-int.admin.ch/api/v1/statuslist/0f936480-1083-4dd0-a888-1bc08026234f.jwt
```

This DID is bound to the business partner kacon gmbh (Swiss UID CHE-325.059.057), which is not a state actor. The statement is an identity trust statement of Trust Protocol 2.0: a JWT signed by the SWIYU trust statement issuer, valid for six months, with a pointer into a status list through which SWIYU can revoke it.

`trust lookup` only decodes and displays the statement. How can we be sure this trust statement is trustworthy? Is it still valid, or has the issuer revoked it? Did a trustworthy issuer issue the trust statement? Is it really about this DID? Can we validate the signatures? Let's run the verification:

```bash
# verify the trust statement for a DID
swiyu-cli trust verify \
    --did did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
```

Output:

```
Trust registry statements for did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
Trust issuer:         did:webvh:QmdVPcfEJgvQAJKEjaTWAhskT1kc59KZQiXNenqHBB7iH5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:4c131dc4-ced1-454b-bbd4-9401c7512e37
Transparency issuer:  did:webvh:QmNTHuhETA3u2ypoujoaEMaZGKf5HpPwkV6ktfgzu7JzMp:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:5e5de412-0e7d-4982-a0ed-bd55a0f25a04
DID status:           [ok]   active (latest versionId 1-QmaXEEJg52JqbX8uWQk8meyxy8qgBcEXNCDi6MuoMAaLJu)
Non-compliance:       [ok]   not on the non-compliance list

Identity trust statements (1)

#1  identity trust statement (swiss-profile-trust:1.0.0)
  iat (issued at):    2026-12-17T10:59:05Z
  issuer:             [ok]   matches expected issuer
  subject:            [ok]   matches the verified DID
  signature:          [ok]   valid (kid: did:webvh:QmdVPcfEJgvQAJKEjaTWAhskT1kc59KZQiXNenqHBB7iH5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:4c131dc4-ced1-454b-bbd4-9401c7512e37#trust-statement-issuer-int-prod-assertion-01)
  freshness:          [ok]   now within nbf..exp (2026-12-17T10:59:05Z..2027-06-17T09:59:05Z)
  status:             [ok]   valid (idx=1902, bits=2)
  entity name:        kacon gmbh
  state actor:        no
  registry ids:       UID CHE-325.059.057
  verdict:            [ok]    trusted

Trust markers this DID is equipped for (a wallet decides per interaction):
  Verified Identity                [ok]   1 of 1 statement(s) valid
  Compliant Actor                  [ok]   not on the non-compliance list
  Transparent Verification         [—]    no statement
  Governed use case authorization  [—]    no statement

Verdict: 1 trusted identity trust statement out of 1 — entity is trusted.
```

The output confirms that the DID itself is active (its log verifies and does not end with a deactivation), that it is not on SWIYU's list of non-compliant actors, and that the trust statement was issued by the expected SWIYU trust statement issuer (`SWIYU_TRUST_ISSUER_DID` from `.env`), is about the verified DID, is still valid (within `nbf..exp` and not revoked), and the signatures check out.

## Publishing what a verifier asks for

A participant that also *verifies* credentials tells holders beforehand what it asks for, and why, with a **verification query public statement (vqPS)** in the Trust Registry. kacon gmbh does not need one to issue credentials; it is shown here for completeness, with another DID that has passed the trust onboarding, too.

The content goes into a JSON file, here `age-check.json`. The `query` names the credential and the claims to present, in the query language DCQL, and presentation requests refer to it by its `scope`:

```json
{
  "sub": "did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f",
  "purpose_name": {
    "default": "Test: age check",
    "de-CH": "Test: Alterskontrolle"
  },
  "purpose_description": {
    "default": "Technical test in the SWIYU Sandbox. Checks whether the holder is over 18.",
    "de-CH": "Technischer Test in der SWIYU-Sandbox. Prüft, ob die Person über 18 ist."
  },
  "scope": "test.age_over_18.v1",
  "query": {
    "credentials": [
      {
        "id": "betaid",
        "format": "dc+sd-jwt",
        "meta": { "vct_values": ["urn:vct:ch.admin.bcs.betaid"] },
        "claims": [{ "path": ["age_over_18"] }]
      }
    ]
  }
}
```

> [!CAUTION]
> A published vqPS is public and cannot be revoked; it only expires, in the Sandbox after about six months. Check the file with `--dry-run` first.

```bash
# check the file and show the request, without submitting it
swiyu-cli trust vqps submit --input age-check.json --dry-run

# submit it and wait until it is published
swiyu-cli trust vqps submit --input age-check.json --out vqps.jwt

# sample output
Submitted vqPS for did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f
  submission:   bace418b-3f91-4bf3-be59-593aa5a6c93a (version 0)
  scope:        test.age_over_18.v1
  status:       PUBLICATION_SUCCEEDED
  id (jti):     9678e2e2-ea14-4f5b-9190-bcca5cfc0832
  expires:      2027-06-22T23:00:00Z
JWT written to vqps.jwt
Check it with: swiyu-cli trust verify --jwt-file vqps.jwt
```

SWIYU signs the statement, so no key of the verifier is involved. The file `vqps.jwt` holds the signed statement, which the verifier passes along with its presentation requests. Like a wallet, we can verify it:

```bash
swiyu-cli trust verify --jwt-file vqps.jwt

# sample output
Expected issuer:      did:webvh:QmNTHuhETA3u2ypoujoaEMaZGKf5HpPwkV6ktfgzu7JzMp:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:5e5de412-0e7d-4982-a0ed-bd55a0f25a04

#1  verification query public statement (swiss-profile-trust:1.0.0)
  iat (issued at):    2026-12-23T15:18:25Z
  subject:            did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f (not checked without --did)
  issuer:             [ok]   matches expected issuer
  signature:          [ok]   valid (kid: did:webvh:QmNTHuhETA3u2ypoujoaEMaZGKf5HpPwkV6ktfgzu7JzMp:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:5e5de412-0e7d-4982-a0ed-bd55a0f25a04#public-transparency-issuer-int-prod-assertion-01)
  freshness:          [ok]   now within nbf..exp (2026-12-23T00:00:00Z..2027-06-22T23:00:00Z)
  content:            [ok]   purpose 21/40, description 74/1000 characters; credential types named
  purpose:            Test: age check
                      de-CH: Test: Alterskontrolle
  description:        Technical test in the SWIYU Sandbox. Checks whether the holder is over 18.
                      de-CH: Technischer Test in der SWIYU-Sandbox. Prüft, ob die Person über 18 ist.
  scope:              test.age_over_18.v1
  credential:         betaid (dc+sd-jwt)
                      types: urn:vct:ch.admin.bcs.betaid
                      claims: age_over_18
  verdict:            [ok]    valid

Verdict: the statement is valid.
```

`swiyu-cli trust lookup --did <DID>` now shows the vqPS, too, and `swiyu-cli trust vqps submissions` lists all submissions of the business partner.

## Using `swiyu-cli` to manage a DID

During the lifecycle of a DID you may need to update one or all of its key pairs (key rotation). At the end of the lifecycle the DID can be deactivated.

### Rotating key pairs associated with a DID

> [!NOTE]
> We created the DID without *key pre-rotation* ([What's that?](#what-is-key-pre-rotation)), and the rotation below does not use it either. For a DID with key pre-rotation, `did rotate` needs additional options; they are described in the appendix.

To rotate all three key pairs of the DID at once:

```bash
# rotate the key pairs
swiyu-cli did rotate \
    --did did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3 \
    --role all
```

Output:

```
Updated DID: did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
New versionId: 2-QmayzFbJrfBBz6QYspQYMNFdA48mo1ot2eu1KzBXxJ4aX1
Keystore hash: 2dfda5c58926
Keystore version: 2
Published to registry: https://identifier-reg.trust-infra.swiyu-int.admin.ch/api/v1/did/17d4baef-47ac-4193-913d-f8a36ec901e3/did.jsonl
```

With `--did`, `swiyu-cli` fetches the published DID log from the Identifier Registry (without `--did`, it reads `did.jsonl` in the current directory, or the file given with `--input`). It generates new key pairs, appends a new entry signed with the current authorized key, and publishes the updated log. The new entry is still signed with the old update key (`did:key:z6MkpmknF39gGYJyNv8JTJF513ZnUwak9BX6HveJkicV9GwF`) and names the new one in `parameters.updateKeys` (`z6MkuYRvPvKkw5PWUamCeF8XZEEY4zAezK1LFc6PCmcwnH1G`); from now on, only the new update key can append entries. The authentication and assertion keys get new key ids with the number counted up (`#auth-key-02`, `#assert-key-02`).

There are now two sets of key pairs for this DID in the `swiyu-cli` keystore:

```bash
swiyu-cli key versions --did 2dfda5c58926
```

Output:

```
1  initial
2  authorized authentication assertion
```

The output tells us that all three key pairs were rotated in the second version. `swiyu-cli key list` and `swiyu-cli key show` now show the keys of version 2.

The DID log now includes two entries:

```bash
# list the DID log entries for this DID
swiyu-cli didlog list \
    --did did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
```

Output:

```
DID:            did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
Keystore hash:  2dfda5c58926

VERSION-ID                                        VERSION-TIME          DEACTIVATED
1-QmaXEEJg52JqbX8uWQk8meyxy8qgBcEXNCDi6MuoMAaLJu  2026-12-17T10:43:46Z  no
2-QmayzFbJrfBBz6QYspQYMNFdA48mo1ot2eu1KzBXxJ4aX1  2026-12-17T10:59:51Z  no
```

The rotation does not affect the trust onboarding: the identity trust statement is about the DID, not about its keys, and `swiyu-cli trust verify` still reports *trusted* after the rotation.

### Deactivating a DID

At the end of its lifecycle, a DID is deactivated. The DID log stays in the Identifier Registry, but a final entry marks the DID as deactivated: it cannot be updated any more, and a deactivation cannot be undone.

The DID space keeps holding the deactivated DID, so deactivating a DID does not free a DID space for a new one (see the end of this section). In this tutorial we deactivate kacon gmbh's DID as the last step; in practice you would only do this once the DID is no longer used, for example after kacon gmbh has moved to a new DID.

```bash
# deactivate the DID
swiyu-cli did deactivate \
    --did did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
```

Output:

```
Deactivated DID: did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
New versionId: 3-QmV2rKqhcA8Bz6DNw7yFXctFAjybvgudYshkdNbHpvysFF
Published to registry: https://identifier-reg.trust-infra.swiyu-int.admin.ch/api/v1/did/17d4baef-47ac-4193-913d-f8a36ec901e3/did.jsonl
```

As with the rotation, `--did` fetches the published log, appends the new entry signed with the current authorized key, and publishes the result. If the upload fails, `swiyu-cli` saves the log with the deactivation entry as `did-pending-<N>.jsonl` in the current directory and names the file in the error message (if that file cannot be written either, it prints the log); `swiyu-cli` has no separate upload command yet, so a retry has to upload that file by hand.

The DID log now has a third entry that deactivates the DID:

```bash
swiyu-cli didlog list \
    --did did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
```

Output:

```
DID:            did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
Keystore hash:  2dfda5c58926

VERSION-ID                                        VERSION-TIME          DEACTIVATED
1-QmaXEEJg52JqbX8uWQk8meyxy8qgBcEXNCDi6MuoMAaLJu  2026-12-17T10:43:46Z  no
2-QmayzFbJrfBBz6QYspQYMNFdA48mo1ot2eu1KzBXxJ4aX1  2026-12-17T10:59:51Z  no
3-QmV2rKqhcA8Bz6DNw7yFXctFAjybvgudYshkdNbHpvysFF  2026-12-17T11:01:51Z  yes
```

In the third entry, `parameters.deactivated` is `true` and `parameters.updateKeys` is empty, so nobody can append further entries.

SWIYU does not revoke the identity trust statement when its subject DID is deactivated: the statement is still published, correctly signed and not revoked. A verifier therefore has to check the DID itself, too. `swiyu-cli trust verify` does this in its `DID status` line and reports the deactivated DID as untrusted (exit code 1), although the statement on its own still verifies:

```bash
swiyu-cli trust verify \
    --did did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
```

Output:

```
Trust registry statements for did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3
Trust issuer:         did:webvh:QmdVPcfEJgvQAJKEjaTWAhskT1kc59KZQiXNenqHBB7iH5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:4c131dc4-ced1-454b-bbd4-9401c7512e37
Transparency issuer:  did:webvh:QmNTHuhETA3u2ypoujoaEMaZGKf5HpPwkV6ktfgzu7JzMp:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:5e5de412-0e7d-4982-a0ed-bd55a0f25a04
DID status:           [fail] deactivated (versionId 3-QmV2rKqhcA8Bz6DNw7yFXctFAjybvgudYshkdNbHpvysFF, 2026-12-17T11:01:51Z)
Non-compliance:       [ok]   not on the non-compliance list

Identity trust statements (1)

#1  identity trust statement (swiss-profile-trust:1.0.0)
  iat (issued at):    2026-12-17T10:59:05Z
  issuer:             [ok]   matches expected issuer
  subject:            [ok]   matches the verified DID
  signature:          [ok]   valid (kid: did:webvh:QmdVPcfEJgvQAJKEjaTWAhskT1kc59KZQiXNenqHBB7iH5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:4c131dc4-ced1-454b-bbd4-9401c7512e37#trust-statement-issuer-int-prod-assertion-01)
  freshness:          [ok]   now within nbf..exp (2026-12-17T10:59:05Z..2027-06-17T09:59:05Z)
  status:             [ok]   valid (idx=1902, bits=2)
  entity name:        kacon gmbh
  state actor:        no
  registry ids:       UID CHE-325.059.057
  verdict:            [ok]    trusted

Trust markers this DID is equipped for (a wallet decides per interaction):
  Verified Identity                [fail] 1 of 1 statement(s) valid, but the DID is not active
  Compliant Actor                  [ok]   not on the non-compliance list
  Transparent Verification         [—]    no statement
  Governed use case authorization  [—]    no statement

Verdict: 1 trusted identity trust statement out of 1, but the DID is not active — entity is untrusted.
```

Finally, the DID space: it now has the status `USER_DEACTIVATED` and still holds the deactivated DID, so it cannot take a new DID. A new DID for kacon gmbh needs a new DID space, created with `swiyu-cli did create --allocate`.

```bash
swiyu-cli did spaces
```

Output:

```
DID-SPACE                             STATUS            CREATED                      DID
17d4baef-47ac-4193-913d-f8a36ec901e3  USER_DEACTIVATED  2026-12-17T10:21:57.979604Z  did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3

No DID space is free; `did create --allocate` creates a new one (counts against the DID quota).
```

> [!NOTE]
> The SWIYU Service Portal does not reflect the deactivation consistently: it still shows the swiyu profile as verified, because the trust statement for the deactivated DID is not revoked, but reports that no DID is set up. The registry data above is consistent.

## Appendix

### What is a Proof of Possession (PoP)?

**What is proven.** A DID is public: anyone can read kacon gmbh's DID and its DID log, including the public keys. Knowing a DID therefore proves nothing. What distinguishes the controller of a DID from everyone else is the possession of the **private keys** that belong to the public keys in the DID document. A Proof of Possession proves exactly this one fact: the applicant holds the private key of the DID's assertion key (`#assert-key-01`).

A PoP does not prove *who* the applicant is. That kacon gmbh is a real company with this UID, address and signatory is established by the application itself: the profile data, the check against the commercial register, and the signed declaration of intent (*Willensäusserung*). The PoP ties that application to the DID: whoever submits it can also sign in the DID's name.

**How it is proven.** By creating a signature with the private key. The private key never leaves the applicant; only the signature is sent. Anyone can check the signature with the public key from the DID log, but only the holder of the private key can produce it.

A signature over arbitrary data is not enough, though: a signature that someone has seen once could be sent again (a *replay*). The Trust Registry therefore uses a **challenge–response** exchange:

1. The Trust Registry hands out a fresh random value, the **nonce** (the *challenge*), for every DID selected in the application.
2. The applicant signs a small document that contains this nonce, the DID and a validity period with the DID's private key (the *response*). This is what `swiyu-cli trust onboard` does for every DID.
3. The Trust Registry checks the response: it fetches the DID log, takes the public key referenced by the response, verifies the signature, and checks that the nonce is the one it handed out, that the document names the right DID, and that it has not expired.

Because the nonce is new for every application and the proof expires after 24 hours, an old or intercepted proof is worthless for any other application.

**What the proof looks like.** A PoP is a JSON Web Token (JWT) in compact form: three base64url-encoded parts separated by dots,

```
<header>.<payload>.<signature>
```

Decoded, header and payload of a PoP for the DID created above look like this (the values of `iat`, `exp` and `nonce` are shown schematically):

```
header:
{
  "alg": "ES256",
  "kid": "did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3#assert-key-01"
}

payload:
{
  "iss":   "did:webvh:QmSc5uBmYwLaq4WyFReUoLv9GFGGGwVZciPMXbP1CKiQ1d:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:17d4baef-47ac-4193-913d-f8a36ec901e3",
  "iat":   <time of creation, Unix seconds>,
  "exp":   <iat + 86400, i.e. 24 hours later>,
  "nonce": "<the challenge from the Trust Registry>"
}
```

* `alg` names the signature algorithm: `ES256`, ECDSA with the P-256 curve and SHA-256, matching the assertion key.
* `kid` (key ID) says which key signed the token: the verification method `#assert-key-01` in the DID document of the DID. The verifier looks it up in the DID log to get the public key.
* `iss` (issuer) is the DID itself; it must match the DID in `kid`.
* `iat` (issued at) and `exp` (expires) limit the validity to 24 hours.
* `nonce` is the challenge from the Trust Registry.

The third part, the signature, is computed with the private assertion key over the first two parts exactly as they appear in the token (`<header>.<payload>`). Changing a single character in the header or payload makes the signature invalid.

`swiyu-cli trust onboard` creates these tokens itself. To create and check a PoP by hand, for example to see what the token looks like, use `swiyu-cli pop create --did <DID> --nonce <nonce>` and `swiyu-cli pop verify --jwt <token> --did <DID>`.

### What is key pre-rotation?

**The problem.** Whoever holds the private **authorized key** of a DID controls its DID log: this key signs new entries. A thief who steals the current authorized key and can also publish to the Identifier Registry can append an entry that replaces the key with one of their own. From then on, only the thief can update the DID, and kacon gmbh is locked out. Rotating the key regularly reduces this risk, because a stolen key becomes useless once it has been replaced. It does not remove it: there is always one current key, and a thief who uses it before the next rotation takes over the DID.

**The idea.** With key pre-rotation, the *next* authorized key is prepared in advance. Its public key is not published yet, only a **hash** of it: a fingerprint from which the key cannot be derived. The next entry in the DID log is only valid if

1. it announces a key that matches a hash published in the previous entry, and
2. it is signed with exactly this key.

A thief who steals the current authorized key can do nothing with it: they would also need the prepared key. That only helps if the prepared key is kept somewhere else, for example on a USB stick in a safe. `swiyu-cli` therefore never puts it into the keystore before it is used.

**What it looks like in the DID log.** The hashes are in `parameters.nextKeyHashes`. In the first log entry of a DID, next to the parameters we have seen above:

```
"parameters": {
  "method": "did:webvh:1.0",
  "portable": false,
  "scid": "<SCID>",
  "updateKeys": [ "<current authorized key>" ],
  "nextKeyHashes": [ "<hash of the next authorized key>" ]
}
```

Every further entry names the prepared key in `updateKeys` and publishes the hash of the key after it, so there is always one key prepared.

**How to use it.** Create the DID with `--next-key-out`. `swiyu-cli` generates the next authorized key, publishes its hash and writes the private key to the given file, here on a USB stick:

```bash
swiyu-cli did create --next-key-out /media/usb/next-1.pem
```

For a rotation, pass the prepared key with `--authorized-key` and have the one after it generated with `--next-key-out`:

```bash
# rotate all three key pairs: --role generates new authentication and assertion keys,
# --authorized-key replaces the authorized key with the prepared one
swiyu-cli did rotate \
    --did <DID> \
    --role authentication --role assertion \
    --authorized-key /media/usb/next-1.pem \
    --next-key-out /media/usb/next-2.pem
```

There is no `--role authorized` here: that option generates a new key, but the new authorized key must be the prepared one. `swiyu-cli` therefore refuses `--role authorized` and `--role all` for a DID with key pre-rotation. Every update uses up a prepared key, even if only the authentication or the assertion key is rotated. Deactivating the DID needs the prepared key, too:

```bash
swiyu-cli did deactivate --did <DID> --authorized-key /media/usb/next-2.pem
```

Key pre-rotation can also be switched on later. For a DID without it, such as the one in this tutorial, the current authorized key signs the entry that publishes the first hash:

```bash
swiyu-cli did rotate --did <DID> --next-key-out /media/usb/next-1.pem
```

To switch it off again, pass `--end-pre-rotation` instead of `--next-key-out` in a rotation.

> [!CAUTION]
> If the prepared key is lost, the DID can **neither be changed nor deactivated** any more, not even with the current authorized key. Keep a backup, or prepare several keys: `--next-key-out` can be given more than once, and any one of the prepared keys can be used for the next entry. The files are **unencrypted**, like the keys in the keystore.

**Why not just keep the current key offline?** The authorized key is only needed to change or deactivate the DID, not for day-to-day work such as signing credentials. Keeping it offline without key pre-rotation therefore already gives good protection. Key pre-rotation goes further in three ways:

* It is a rule, not a habit: every verifier checks it. A leaked copy of the current key is not enough to change the DID.
* The next public key stays hidden behind its hash until it is used, so it cannot be attacked even if the signature algorithm is broken one day.
* It fits how `swiyu-cli` works: the current authorized key is always in the keystore, the prepared key is not.

In both cases, the next key should not be generated on a computer that an attacker may control. `--next-key-out` generates it on the computer `swiyu-cli` runs on. To be stricter, generate the Ed25519 key pair on an offline computer and pass only the public key (a PEM file) with `--next-public-key`:

```bash
swiyu-cli did create --next-public-key next-1-public.pem
```

The private key is then needed on the computer with `swiyu-cli` only when the next entry is signed.

**What it does not protect.** Key pre-rotation only secures control over the DID log. Someone who steals the assertion key can still sign in kacon gmbh's name until that key is rotated.

[swiyu-onboarding]: https://swiyu-admin-ch.github.io/cookbooks/onboarding-base-and-trust-registry/
[agov]: https://www.agov.admin.ch/de
[ePortal]: https://eportal.admin.ch/
[service-portal]: https://portal.trust-infra.swiyu-int.admin.ch
[api-selfservice]: https://selfservice.api.admin.ch/api-selfservice/apis
