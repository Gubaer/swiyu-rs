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
5. Step *Übergabe an Entwicklung* (handover to development): the page *Grundlegende technische Einrichtung* (basic technical setup) asks how to set up the profile's first DID. Select **Einrichtung selbst vornehmen** (do the setup yourself). The page then lists the setup steps (subscribe to the SWIYU APIs, create a DID log, upload it) and the parameters you need: the Identifier Registry API URL (labelled *API-URL Base Registry*) and the Business Partner ID. In this tutorial, `swiyu-cli` creates and uploads the DID log. Don't rely on the portal for the DID spaces: right after the profile is created, the Identifier Registry already holds one empty DID space for it, but the portal shows no DID space ID here, and the profile overview reports *NaN freie DID-Spaces verfügbar*.
6. Click **Weiter**. The page *Registrierung abgeschlossen* (registration complete) confirms that the swiyu profile with its Business Partner ID has been created. Click **Zur Administrationsübersicht** (to the admin overview).

The admin overview now lists the new swiyu profile kacon gmbh with its Business Partner ID (e.g. `72350229-c764-46d5-995b-e0f4ad932640`) and the status *Nicht verifiziert* (not verified). The status changes to *Verifiziert* (verified) after the trust onboarding further below. Write down the Business Partner ID, we will use it in later steps. It is also shown in the top-right corner of the API self-service portal.

## Get API keys to access the SWIYU APIs

Follow section 2 *Subscribe to Swiyu Trust Infrastructure APIs* of the cookbook [Onboarding the swiyu Base & Trust Registry][swiyu-onboarding]: in the [API self-service portal][api-selfservice], select the business partner kacon gmbh and subscribe an application to the identifier registry API (`swiyucorebusiness_identifier`) and, for the trust onboarding later on, to the trust registry API (`swiyucorebusiness_trust`). The cookbook also lists the status registry API (`swiyucorebusiness_status`), which `swiyu-cli` does not use yet. Of the credentials you obtain, you need the **customer key**, the **customer secret**, and the **bootstrap refresh token**. `swiyu-cli` exchanges the refresh token for a short-lived access token and keeps the rotated refresh token in its token cache (`~/.swiyu-cli/tokens.json`), so you do not paste an access token by hand. Save these and treat the secret and refresh token as secrets.

## Configure `swiyu-cli`

* copy `.env.example` to `.env`
* edit `.env` and fill in `SWIYU_PARTNER_ID` and the credentials `SWIYU_CUSTOMER_KEY`, `SWIYU_CUSTOMER_SECRET`, and `SWIYU_BOOTSTRAP_REFRESH_TOKEN` from the previous steps (the names follow the SWIYU onboarding cookbook; `.env.example` explains the API-specific sets that override them)
* the URLs of the Sandbox (Public Beta) — `SWIYU_TOKEN_URL`, the identifier and trust registry URLs — and the DID of the SWIYU trust statement issuer (`SWIYU_TRUST_ISSUER_DID`) are already filled in

If you work with `direnv`, it automatically populates environment variables from `.env`. Otherwise, source `.env` manually:

```bash
source .env
```

## Create a DID for kacon gmbh

We have to create a DID that we can bind to the business partner kacon gmbh. The Sandbox (Public Beta) uses `did:webvh` 1.0 in the Swiss profile, which is what `swiyu-cli did create` produces.

The DID is published into a DID space of the business partner. The Identifier Registry creates one empty DID space together with the swiyu profile, so no extra step is needed for the first DID: `swiyu-cli did create` uses the oldest DID space that holds no DID yet (or the one given with `--entry-id`). For further DIDs, `swiyu-cli did create --allocate` creates a new DID space first; each new DID space counts against the business partner's DID quota.

```bash
# create a new DID in the DID space that came with the swiyu profile
swiyu-cli did create
```

Output:

```
Generated DID: did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f
Saved DID log entry: did.jsonl
Keystore hash: 07c6f591e47c
Published to registry: https://identifier-reg.trust-infra.swiyu-int.admin.ch/api/v1/did/6184dbd8-bfe7-408f-a547-e5732e147c6f
```

The last path segment of the DID, `6184dbd8-bfe7-408f-a547-e5732e147c6f`, is the ID of the DID space the DID was published into.

Three key pairs are associated with the generated DID. `swiyu-cli` generated them and stored them in the `swiyu-cli` keystore (`~/.swiyu-cli/keys` by default; override with `--keystore` or `SWIYU_CLI_KEYSTORE`). You can look them up:

> [!CAUTION]
> The `swiyu-cli` keystore writes private keys to disk **unencrypted** (PEM files in the keystore directory). This is fine for development against the SWIYU Sandbox (Public Beta), but **do not use `swiyu-cli` for production keys**.

```bash
# list the entries in the key store; includes the entry for the DID we just generated
swiyu-cli key list
```

Output (shortened to the entry for our DID):

```
07c6f591e47c  did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f
```

```bash
# show the public keys associated with the DID
swiyu-cli key show --did 07c6f591e47c
# or:
swiyu-cli key show --did did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f
```

This lists the three public keys associated with the DID:

```
# authorized
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEASbwqFQDHYP1KHTAh77w4xREU19mbAZvWxsG46WVE5/8=
-----END PUBLIC KEY-----

# authentication
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEQgKPEtOCzHaoamBZjtwXxnu4w84z
jcA4NNsW08OGSme/zam7bXisUXEYS039Do0ScEDKb2hZ9lQMJcCVNO67ug==
-----END PUBLIC KEY-----

# assertion
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEs7MzmrSfBFZJ6rpi5sqahuvfmK/I
zwx2n0V479R5kUA6eDayczhE9xvlKR6PTtLsbMKEu+dfjOGQYTTwyPb9EQ==
-----END PUBLIC KEY-----
```

The DID is also registered in the SWIYU Identifier Registry. `swiyu-cli` created a DID log for the DID and populated it with a genesis entry. We can fetch the DID log from the Identifier Registry:

```bash
swiyu-cli didlog list --did did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f
```

Output:

```
DID:            did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f
Keystore hash:  07c6f591e47c

VERSION-ID                                        VERSION-TIME          DEACTIVATED
1-QmT8GxaY3TSTNRZ7vMirrJaLhtHyABZCSAdaKBXfEuaGC3  2026-12-14T12:36:10Z  no
```

There is currently only the initial DID log entry for our DID. The line `Keystore hash:  07c6f591e47c` tells us that our `swiyu-cli` keystore manages the key pairs for this DID under that hash.

Let's have a closer look at the first DID log entry:

```bash
# show the first entry in the DID log for this DID
swiyu-cli didlog entry \
    --did did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f \
    --at 1
```

Output:

```json
{
  "parameters": {
    "method": "did:webvh:1.0",
    "portable": false,
    "scid": "QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc",
    "updateKeys": [
      "z6MkjR6DmXhYnZWL97PrdUJgVH1BLceXAgTbZY8TDoZ9brNA"
    ]
  },
  "proof": [
    {
      "created": "2026-12-14T12:36:10Z",
      "cryptosuite": "eddsa-jcs-2022",
      "proofPurpose": "assertionMethod",
      "proofValue": "z4VDM1ah6VZAqfwpzgs6axbA8VvTyTcFgjjXp8Z7JchB1VLKzgEQ3rBdsfy39ttiWX4bfSkkFVM5FnSWiLuDT3FmZ",
      "type": "DataIntegrityProof",
      "verificationMethod": "did:key:z6MkjR6DmXhYnZWL97PrdUJgVH1BLceXAgTbZY8TDoZ9brNA#z6MkjR6DmXhYnZWL97PrdUJgVH1BLceXAgTbZY8TDoZ9brNA"
    }
  ],
  "state": {
    "assertionMethod": [
      "did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f#assert-key-01"
    ],
    "authentication": [
      "did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f#auth-key-01"
    ],
    "id": "did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f",
    "profile_version": "swiss-profile-anchor:1.0.0",
    "verificationMethod": [
      {
        "controller": "did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f",
        "id": "did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f#auth-key-01",
        "publicKeyJwk": {
          "crv": "P-256",
          "kid": "auth-key-01",
          "kty": "EC",
          "x": "QgKPEtOCzHaoamBZjtwXxnu4w84zjcA4NNsW08OGSmc",
          "y": "v82pu214rFFxGEtN_Q6NEnBAym9oWfZUDCXAlTTuu7o"
        },
        "type": "JsonWebKey2020"
      },
      {
        "controller": "did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f",
        "id": "did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f#assert-key-01",
        "publicKeyJwk": {
          "crv": "P-256",
          "kid": "assert-key-01",
          "kty": "EC",
          "x": "s7MzmrSfBFZJ6rpi5sqahuvfmK_Izwx2n0V479R5kUA",
          "y": "Ong2snM4RPcb5Skej07S7GzChLvnX4zhkGE08Mj2_RE"
        },
        "type": "JsonWebKey2020"
      }
    ]
  },
  "versionId": "1-QmT8GxaY3TSTNRZ7vMirrJaLhtHyABZCSAdaKBXfEuaGC3",
  "versionTime": "2026-12-14T12:36:10Z"
}
```

A `did:webvh` 1.0 log entry is a JSON object: `parameters` carries the DID method and the update keys, `state` is the DID document, and `proof` is the signature over the entry. `profile_version` marks the entry as following the Swiss profile.

The three public keys we previously found in the `swiyu-cli` keystore are also present in this DID log entry:

* The key with role `authorized` is the update key in `parameters.updateKeys`, and the one referenced by the proof's `verificationMethod`:

```json
"verificationMethod": "did:key:z6MkjR6DmXhYnZWL97PrdUJgVH1BLceXAgTbZY8TDoZ9brNA#z6MkjR6DmXhYnZWL97PrdUJgVH1BLceXAgTbZY8TDoZ9brNA"
```

* The key with role `authentication`:

```json
"publicKeyJwk": {
  "crv": "P-256",
  "kid": "auth-key-01",
  "kty": "EC",
  "x": "QgKPEtOCzHaoamBZjtwXxnu4w84zjcA4NNsW08OGSmc",
  "y": "v82pu214rFFxGEtN_Q6NEnBAym9oWfZUDCXAlTTuu7o"
}
```

* The key with role `assertion`:

```json
"publicKeyJwk": {
  "crv": "P-256",
  "kid": "assert-key-01",
  "kty": "EC",
  "x": "s7MzmrSfBFZJ6rpi5sqahuvfmK_Izwx2n0V479R5kUA",
  "y": "Ong2snM4RPcb5Skej07S7GzChLvnX4zhkGE08Mj2_RE"
}
```

The DID log in the SWIYU Identifier Registry is public. Any verifier who knows our DID can fetch the log and extract the public keys to verify signatures generated with the corresponding private keys.

## Associate the DID with the business partner kacon gmbh

The DID we generated is not yet associated with the business partner kacon gmbh. Neither the DID itself nor the DID's log mentions the name (kacon gmbh) or the **Business Partner ID** (`72350229-c764-46d5-995b-e0f4ad932640`).

To bind the DID to the business partner kacon gmbh, SWIYU has to publish an identity trust statement for it in the SWIYU Trust Registry. Before the trust onboarding, there is no such statement:

```bash
# look up the SWIYU trust granted to our DID
swiyu-cli trust lookup \
    --did did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f
```

Output:

```
No trust statements found for did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f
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
  NOT_SUPPLIED  did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f
Dry run: created 1 proof(s) of possession; nothing was submitted.
```

`NOT_SUPPLIED` means the Trust Registry has not yet received a proof of possession for this DID. Now submit the proofs:

```bash
swiyu-cli trust onboard
```

Output:

```
DIDs in the trust onboarding submission:
  NOT_SUPPLIED  did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f
Submitted 1 proof(s) of possession:
  VALID         did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f (verified 2026-12-14T12:48:49.462689Z)
Submission ed984ed9-05ed-4228-a262-cb0abad4cd67: UNSUBMITTED
Next step: submit the application in the SWIYU Service Portal. Accepting the proofs of possession does not submit it.
```

The Trust Registry verified the proof of possession (`VALID`). The submission ID is the ID of the application in the Service Portal; the application itself is still `UNSUBMITTED` until it is submitted in the portal (step 5). The profile overview in the portal now reports that all proofs of possession were registered; continue the application with **Verifizierung fortsetzen** (continue verification) and submit it.

In the Sandbox (Public Beta), the application is checked automatically. The portal confirms right away with *Überprüfung erfolgreich abgeschlossen* (verification completed successfully): kacon gmbh is entered in the Trust Registry, and the swiyu profile's status changes to *Verifiziert*. The identity trust statement is published within seconds.

### Looking up and verifying the trust statement

Once the trust statement is published, `trust lookup` shows it:

```bash
# look up whether the DID is bound to a business partner
swiyu-cli trust lookup \
    --did did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f
```

Output:

```
Trust statements for did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f

#1  identity trust statement (swiss-profile-trust:1.0.0)
  issuer:            did:webvh:QmdVPcfEJgvQAJKEjaTWAhskT1kc59KZQiXNenqHBB7iH5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:4c131dc4-ced1-454b-bbd4-9401c7512e37
  signing key:       did:webvh:QmdVPcfEJgvQAJKEjaTWAhskT1kc59KZQiXNenqHBB7iH5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:4c131dc4-ced1-454b-bbd4-9401c7512e37#trust-statement-issuer-int-prod-assertion-01
  subject:           did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f
  id (jti):          f7c8c304-774e-48f3-9d6b-f24e999f2c59
  iat (issued at):   2026-12-14T12:59:38Z
  nbf (not before):  2026-12-14T12:59:38Z
  exp (expires):     2027-06-14T11:59:38Z
  entity name:       kacon gmbh
  state actor:       no
  registry ids:      UID CHE-325.059.057
  status:            idx=1817
                     https://status-reg.trust-infra.swiyu-int.admin.ch/api/v1/statuslist/0f936480-1083-4dd0-a888-1bc08026234f.jwt
```

This DID is bound to the business partner kacon gmbh (Swiss UID CHE-325.059.057), which is not a state actor. The statement is an identity trust statement of Trust Protocol 2.0: a JWT signed by the SWIYU trust statement issuer, valid for six months, with a pointer into a status list through which SWIYU can revoke it.

`trust lookup` only decodes and displays the statement. How can we be sure this trust statement is trustworthy? Is it still valid, or has the issuer revoked it? Did a trustworthy issuer issue the trust statement? Is it really about this DID? Can we validate the signatures? Let's run the verification:

```bash
# verify the trust statement for a DID
swiyu-cli trust verify \
    --did did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f
```

Output:

```
Trust statements for did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f
Expected issuer:    did:webvh:QmdVPcfEJgvQAJKEjaTWAhskT1kc59KZQiXNenqHBB7iH5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:4c131dc4-ced1-454b-bbd4-9401c7512e37

#1  identity trust statement (swiss-profile-trust:1.0.0)
  iat (issued at):    2026-12-14T12:59:38Z
  issuer:             [ok]   matches expected issuer
  subject:            [ok]   matches the verified DID
  signature:          [ok]   valid (kid: did:webvh:QmdVPcfEJgvQAJKEjaTWAhskT1kc59KZQiXNenqHBB7iH5:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:4c131dc4-ced1-454b-bbd4-9401c7512e37#trust-statement-issuer-int-prod-assertion-01)
  freshness:          [ok]   now within nbf..exp (2026-12-14T12:59:38Z..2027-06-14T11:59:38Z)
  status:             [ok]   valid (idx=1817, bits=2)
  entity name:        kacon gmbh
  state actor:        no
  verdict:            [ok]    trusted

Verdict: 1 trusted statement out of 1 — entity is trusted.
```

The output confirms that the trust statement was issued by the expected SWIYU trust statement issuer (`SWIYU_TRUST_ISSUER_DID` from `.env`), is about the verified DID, is still valid (within `nbf..exp` and not revoked), and the signatures check out.

## Using `swiyu-cli` to manage a DID

During the lifecycle of a DID you may need to update one or all of its key pairs (key rotation). At the end of the lifecycle the DID can be deactivated.

### Rotating key pairs associated with a DID

To rotate all three key pairs of the DID at once:

```bash
# rotate the key pairs
swiyu-cli did rotate \
    --did did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f \
    --role all
```

Output:

```
Updated DID: did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f
New versionId: 2-QmZARGZy1ZKrs3oLL7aN58itDCZUJXVqP6Eg91SeihxDpo
Keystore hash: 07c6f591e47c
Keystore version: 2
Published to registry: https://identifier-reg.trust-infra.swiyu-int.admin.ch/api/v1/did/6184dbd8-bfe7-408f-a547-e5732e147c6f/did.jsonl
```

With `--did`, `swiyu-cli` fetches the published DID log from the Identifier Registry (without `--did`, it reads `did.jsonl` in the current directory, or the file given with `--input`). It generates new key pairs, appends a new entry signed with the current authorized key, and publishes the updated log. The new entry is still signed with the old update key (`did:key:z6MkjR6DmXhYnZWL97PrdUJgVH1BLceXAgTbZY8TDoZ9brNA`) and names the new one in `parameters.updateKeys` (`z6MkjpfWUHmM5U1LFZMouPsBD3ezb3ELQcYoKGA89LA9XVJ9`); from now on, only the new update key can append entries. The authentication and assertion keys get new key ids with the number counted up (`#auth-key-02`, `#assert-key-02`).

There are now two sets of key pairs for this DID in the `swiyu-cli` keystore:

```bash
swiyu-cli key versions --did 07c6f591e47c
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
    --did did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f
```

Output:

```
DID:            did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f
Keystore hash:  07c6f591e47c

VERSION-ID                                        VERSION-TIME          DEACTIVATED
1-QmT8GxaY3TSTNRZ7vMirrJaLhtHyABZCSAdaKBXfEuaGC3  2026-12-14T12:36:10Z  no
2-QmZARGZy1ZKrs3oLL7aN58itDCZUJXVqP6Eg91SeihxDpo  2026-12-14T13:15:24Z  no
```

The rotation does not affect the trust onboarding: the identity trust statement is about the DID, not about its keys, and `swiyu-cli trust verify` still reports *trusted* after the rotation.

### Deactivating a DID

A DID can be deactivated when it is no longer in use. The DID log still exists in the Identifier Registry, but a final entry marks the DID as deactivated.

To keep the DID of kacon gmbh that we have just registered in the Trust Registry, the example in this section uses a second DID of kacon gmbh, created only for this purpose. The DID space that came with the swiyu profile already holds the first DID, so `--allocate` creates a new DID space for it; like every new DID space, it counts against the business partner's DID quota. `did create` refuses to overwrite an existing log file (unless given `--force`), and `did.jsonl` already holds the log of the first DID, so `--out` writes the second DID's log to its own file:

```bash
# create a second DID in a new DID space
swiyu-cli did create --allocate --out did-to-deactivate.jsonl
```

The output has the same form as for the first DID; the DID used below is `did:webvh:QmNQGrcKEmYNMfW7ZtdTiGg75yEskBfb3kwh9NgKBGzFat:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:67851597-cc4a-499c-97f6-a9562f967e09`.

> [!NOTE]
> The Identifier Registry of the Sandbox (Public Beta) currently rejects the upload of the deactivation entry for `did:webvh` DIDs with HTTP 400 `invalid DID document: Document has been deactivated.` This also happens with logs produced by the official DID Toolbox (2.3.2), so it is an issue on the registry side. Until it is fixed, `did deactivate` fails at the publish step against the Sandbox. With `--did` there is no local log file, so `swiyu-cli` saves the log with the deactivation entry as `did-pending-<N>.jsonl` in the current directory and names the file in the error message. `swiyu-cli` has no separate upload command yet, so a retry has to upload that file by hand.

```bash
# deactivate the DID
swiyu-cli did deactivate \
    --did did:webvh:QmNQGrcKEmYNMfW7ZtdTiGg75yEskBfb3kwh9NgKBGzFat:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:67851597-cc4a-499c-97f6-a9562f967e09
```

Once the registry accepts the deactivation entry, list the DID log to confirm the deactivation:

```bash
swiyu-cli didlog list \
    --did did:webvh:QmNQGrcKEmYNMfW7ZtdTiGg75yEskBfb3kwh9NgKBGzFat:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:67851597-cc4a-499c-97f6-a9562f967e09
```

The log then has a second entry, after the genesis entry, with `DEACTIVATED  yes`, confirming the DID is deactivated.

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
  "kid": "did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f#assert-key-01"
}

payload:
{
  "iss":   "did:webvh:QmQkcvuZ9EGF4LnNcQyFMmFYcxgWgAh2opoMALEx3DTCPc:identifier-reg.trust-infra.swiyu-int.admin.ch:api:v1:did:6184dbd8-bfe7-408f-a547-e5732e147c6f",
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

[swiyu-onboarding]: https://swiyu-admin-ch.github.io/cookbooks/onboarding-base-and-trust-registry/
[agov]: https://www.agov.admin.ch/de
[ePortal]: https://eportal.admin.ch/
[service-portal]: https://portal.trust-infra.swiyu-int.admin.ch
[api-selfservice]: https://selfservice.api.admin.ch/api-selfservice/apis
