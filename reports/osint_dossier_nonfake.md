# OSINT Investigation Dossier

- **Generated (UTC):** `2026-12-16T09:51:49Z`
- **Case:** `nonfake`
- **Target:** `nonfake`
- **Scope:** `unset`
- **OPSEC Mode:** `passive`
- **Max Hops:** `2`
- **Operator Brief (unverified hints):**
  - yurii klymenko, tg: @howeverpossible, github: https://github.com/NoNFake, ukraine kyiv< now live in Denmark Copenhagen
  - yurii klymenko, kyiv, duikt, denmark, tg: https://t.me/howeverpossible

## Executive Summary

- **Entities:** 540 ({'domain': 151, 'email': 76, 'media': 13, 'pgp_key': 107, 'profile': 20, 'query': 67, 'repo': 17, 'tracker_id': 2, 'username': 87})
- **Filtered Noise Entities:** 7
- **Relations:** 664 ({'LEAD': 636, 'REFUTED': 24, 'VERIFIED': 4})
- **Evidence Artifacts:** 97

## Resolved Actor / Target Clusters

### Cluster 1: `username:uraklimek` [VERIFIED] (6 nodes)
- **Handles:** `uraklimek`
- **Profiles:** `github:nonfake`, `gitlab:uraklimek`, `leetcode:nonfake`, `linkedin:yurii-klymenko-9abb4429a`, `medium:uraklimek`
- **Names:** MediumNoNFake – Medium, NoNFake, Yurii Klymenko
- **Domains:** `blog.medium.com`, `help.medium.com`, `leetcode.com`, `policy.medium.com`, `speechify.com`, `status.medium.com`, `www.linkedin.com`

### Cluster 2: `username:klymenko` [LEAD] (5 nodes)
- **Handles:** `klymenko`
- **Profiles:** `habr:klymenko`, `medium:klymenko`, `steam:klymenko`, `telegram:klymenko`
- **Names:** Medium, Steam Community :: Falcon, Telegram: Contact @klymenko, klymenko
     -  / Habr
- **Emails:** `dklymenk@ukraine.studio.gd`, `fidaj@ukr.net`, `paul@planetark.org`, `pavel.klymenko@tubemogul.com`
- **Domains:** `account.habr.com`, `blog.medium.com`, `business.habr.com`, `company.habr.com`, `habr.com`, `help.medium.com`, `policy.medium.com`, `speechify.com`, `status.medium.com`, `steamcommunity.com`, `store.steampowered.com`

### Cluster 3: `username:n0nfake` [LEAD] (2 nodes)
- **Handles:** `n0nfake`
- **Profiles:** `telegram:n0nfake`
- **Names:** ­­ – Telegram
- **Domains:** `t.me`

### Cluster 4: `username:nnfake` [LEAD] (2 nodes)
- **Handles:** `nnfake`
- **Profiles:** `telegram:nnfake`
- **Names:** Щавель уже красный😜 – Telegram
- **Domains:** `t.me`

### Cluster 5: `username:nonfake` [LEAD] (2 nodes)
- **Handles:** `nonfake`
- **Profiles:** `telegram:nonfake`
- **Names:** Non Fake – Telegram, Yurii Klymenko
- **Locations:** Copenhagen, Denmark
- **Observed Timezones:** `+00:00`
- **Emails:** `lagers620@gmail.com`
- **Domains:** `t.me`

### Cluster 6: `username:nonfake_beta_bot` [LEAD] (2 nodes)
- **Handles:** `nonfake_beta_bot`
- **Profiles:** `telegram:nonfake_beta_bot`
- **Names:** Telegram: Launch @nonfake_beta_bot

### Cluster 7: `username:qwm_code` [LEAD] (2 nodes)
- **Handles:** `qwm_code`
- **Profiles:** `telegram:qwm_code`
- **Names:** qurii code – Telegram
- **Domains:** `t.me`

### Cluster 8: `username:yuraklymenko` [LEAD] (2 nodes)
- **Handles:** `yuraklymenko`
- **Profiles:** `github:yuraklymenko`
- **Names:** Yurii Klymenko
- **Locations:** Wroclaw, Poland

### Cluster 9: `domain:github.com` [LEAD] (1 nodes)
- **Domains:** `docs.github.com`, `github.com`, `learn.github.com`, `leetcode.com`

### Cluster 10: `domain:gitlab.com` [LEAD] (1 nodes)
- **Domains:** `gitlab.com`, `schema.org`, `secure.gravatar.com`

### Cluster 11: `domain:medium.com` [LEAD] (1 nodes)
- **Domains:** `blog.medium.com`, `help.medium.com`, `medium.com`, `miro.medium.com`, `policy.medium.com`, `schema.org`, `speechify.com`, `status.medium.com`

### Cluster 12: `domain:raw.githubusercontent.com` [LEAD] (1 nodes)
- **Domains:** `raw.githubusercontent.com`

### Cluster 13: `domain:t.me` [LEAD] (1 nodes)
- **Domains:** `t.me`

### Cluster 14: `domain:youtube.com` [LEAD] (1 nodes)
- **Domains:** `youtube.com`

### Cluster 15: `repo:qwm` [LEAD] (1 nodes)
- **Observed Timezones:** `+02:00`

### Cluster 16: `username:yurii` [LEAD] (1 nodes)
- **Handles:** `yurii`
- **Emails:** `2kuzminov@gmail.com`, `49019@list.ru`, `arabika-2007@mail.ru`, `azyur@mail.ru`, `bitkov@tantieme.ru`, `botsman141@mail.ru`, `docker-unittests@yandex.ru`, `fiziognomika@protonmail.com`, `foto@foto-fabrika.com`, `gorbusha68@mail.ru`, `gsh@bk.ru`, `hoo_gaken@pochta.ru`, `invader.darkzone@gmail.com`, `iprokule@gmail.com`, `karelin.yuri@yandex.ru`

## Verified Facts

- **#421** `profile:github:nonfake` --`links_to_handle`--> `username:qwm_code` | conf=0.90 | sources=[profile_enum, telegram_public_preview, web_page] | sha256=[`20e91abca093`, `dd770880bfb8`, `2d9f6c893a02`, `89bae83aff9e`] · critic: PROMOTE (Bidirectional cross-link between the GitHub profile README and live Telegram channel preview independently confirms the handle attribution; no CDN, shared-hosting, homonym, or circularity blocker applies.)
- **#490** `profile:gitlab:uraklimek` --`same_actor`--> `profile:github:nonfake` | conf=0.90 | sources=[git_local_commits, github_api, username_enum] | sha256=[`619543136172`, `98661ac9c094`, `8f47e242674b`] · critic: PROMOTE (Three independent primary families converge on a distinctive handle plus a shared verified author email across 722 commits, and no falsification factor (CDN, shared hosting, homonym-only, or circular sourcing) applies.)
- **#493** `profile:leetcode:nonfake` --`same_actor`--> `profile:github:nonfake` | conf=0.90 | sources=[github_api, leetcode_profile, personal_site] | sha256=[`c3da854ab9ac`, `12c8cf8e0ae1`, `d90949ced03f`] · critic: PROMOTE (Cross-platform self-declared githubUrl and byte-identical website field across LeetCode and GitHub API, plus a corroborating personal site, give 3 primary families with no CDN, shared-hosting, homonym, or circularity blocker.)
- **#496** `profile:linkedin:yurii-klymenko-9abb4429a` --`same_actor`--> `profile:github:nonfake` | conf=0.90 | sources=[ddg_serp, github_raw_readme, personal_site] | sha256=[`391019d33966`, `20e91abca093`, `d90949ced03f`] · critic: PROMOTE (Exact LinkedIn URL is cross-linked from the GitHub profile README and corroborated by the personal-site DUIKT bio plus a SERP snippet; no falsification factor applies.)

## Working Hypotheses

_None._

## Unverified Leads

- **#1** `username:nonfakedev` --`variant_of`--> `username:nonfake` | conf=0.25 | sources=[handle_variants] | sha256=[`863d09cb7fdd`]
- **#2** `username:nonfake_dev` --`variant_of`--> `username:nonfake` | conf=0.25 | sources=[handle_variants] | sha256=[`863d09cb7fdd`]
- **#3** `username:nonfake01` --`variant_of`--> `username:nonfake` | conf=0.25 | sources=[handle_variants] | sha256=[`863d09cb7fdd`]
- **#4** `username:nonfake1` --`variant_of`--> `username:nonfake` | conf=0.25 | sources=[handle_variants] | sha256=[`863d09cb7fdd`]
- **#5** `username:thenonfake` --`variant_of`--> `username:nonfake` | conf=0.25 | sources=[handle_variants] | sha256=[`863d09cb7fdd`]
- **#6** `username:realnonfake` --`variant_of`--> `username:nonfake` | conf=0.25 | sources=[handle_variants] | sha256=[`863d09cb7fdd`]
- **#7** `query:nonfake username` --`mentioned_in`--> `domain:www.namegeneratorcentral.com` | conf=0.25 | sources=[web_search] | sha256=[`4f65a90a1ad3`]
- **#8** `query:nonfake username` --`mentioned_in`--> `domain:www.wikihow.com` | conf=0.25 | sources=[web_search] | sha256=[`4f65a90a1ad3`]
- **#9** `query:nonfake username` --`mentioned_in`--> `domain:usernamesearcher.com` | conf=0.25 | sources=[web_search] | sha256=[`4f65a90a1ad3`]
- **#10** `query:nonfake username` --`mentioned_in`--> `domain:www.usersniper.com` | conf=0.25 | sources=[web_search] | sha256=[`4f65a90a1ad3`]
- **#11** `query:nonfake username` --`mentioned_in`--> `domain:lingojam.com` | conf=0.25 | sources=[web_search] | sha256=[`4f65a90a1ad3`]
- **#12** `query:nonfake username` --`mentioned_in`--> `domain:usernamegenerator.com` | conf=0.25 | sources=[web_search] | sha256=[`4f65a90a1ad3`]
- **#13** `query:nonfake username` --`mentioned_in`--> `domain:www.wundervault.com` | conf=0.25 | sources=[web_search] | sha256=[`4f65a90a1ad3`]
- **#14** `query:nonfake username` --`mentioned_in`--> `domain:www.security.org` | conf=0.25 | sources=[web_search] | sha256=[`4f65a90a1ad3`]
- **#15** `query:nonfake username` --`mentioned_in`--> `domain:instantusername.com` | conf=0.25 | sources=[web_search] | sha256=[`4f65a90a1ad3`]
- **#16** `query:nonfake username` --`mentioned_in`--> `domain:www.idcrawl.com` | conf=0.25 | sources=[web_search] | sha256=[`4f65a90a1ad3`]
- **#17** `domain:github.com` --`links_to_domain`--> `domain:docs.github.com` | conf=0.25 | sources=[web_page] | sha256=[`47f57cb28472`]
- **#18** `domain:github.com` --`links_to_domain`--> `domain:learn.github.com` | conf=0.25 | sources=[web_page] | sha256=[`47f57cb28472`]
- **#19** `domain:github.com` --`mentions_handle`--> `username:github` | conf=0.25 | sources=[web_page] | sha256=[`47f57cb28472`]
- **#20** `domain:github.com` --`mentions_handle`--> `username:nonfake` | conf=0.25 | sources=[web_page] | sha256=[`47f57cb28472`]
- **#21** `domain:github.com` --`mentions_handle`--> `username:qwm_code` | conf=0.25 | sources=[web_page] | sha256=[`47f57cb28472`]
- **#22** `domain:t.me` --`mentions_handle`--> `username:howeverpossible` | conf=0.25 | sources=[web_page] | sha256=[`2bfa8d146500`]
- **#23** `domain:t.me` --`mentions_handle`--> `username:nonfake_beta_bot` | conf=0.25 | sources=[web_page] | sha256=[`2bfa8d146500`]
- **#24** `domain:t.me` --`mentions_handle`--> `username:telegram` | conf=0.25 | sources=[web_page] | sha256=[`2bfa8d146500`]
- **#25** `domain:t.me` --`mentions_handle`--> `username:uix_music_bot` | conf=0.25 | sources=[web_page] | sha256=[`2bfa8d146500`]
- **#26** `domain:t.me` --`mentions_handle`--> `username:yurii_photos` | conf=0.25 | sources=[web_page] | sha256=[`2bfa8d146500`]
- **#27** `query:"nonfake" github` --`mentioned_in`--> `domain:github.com` | conf=0.25 | sources=[web_search] | sha256=[`93765120359a`]
- **#28** `query:"nonfake" github` --`mentioned_in`--> `domain:gist.github.com` | conf=0.25 | sources=[web_search] | sha256=[`93765120359a`]
- **#29** `query:Yurii Klymenko Copenhagen` --`mentioned_in`--> `domain:yuraklymenko.github.io` | conf=0.25 | sources=[web_search] | sha256=[`391019d33966`]
- **#30** `query:Yurii Klymenko Copenhagen` --`mentioned_in`--> `domain:dk.linkedin.com` | conf=0.25 | sources=[web_search] | sha256=[`391019d33966`]
- **#31** `query:Yurii Klymenko Copenhagen` --`mentioned_in`--> `domain:www.instagram.com` | conf=0.25 | sources=[web_search] | sha256=[`391019d33966`]
- **#32** `query:Yurii Klymenko Copenhagen` --`mentions_handle`--> `username:klim__` | conf=0.25 | sources=[web_search] | sha256=[`391019d33966`]
- **#33** `query:Yurii Klymenko Copenhagen` --`mentioned_in`--> `domain:www.linkedin.com` | conf=0.25 | sources=[web_search] | sha256=[`391019d33966`]
- **#34** `query:Yurii Klymenko Copenhagen` --`mentioned_in`--> `domain:ca.linkedin.com` | conf=0.25 | sources=[web_search] | sha256=[`391019d33966`]
- **#35** `query:Yurii Klymenko Copenhagen` --`mentioned_in`--> `domain:ua.linkedin.com` | conf=0.25 | sources=[web_search] | sha256=[`391019d33966`]
- **#36** `query:Yurii Klymenko Copenhagen` --`mentions_handle`--> `username:yuriy` | conf=0.25 | sources=[web_search] | sha256=[`391019d33966`]
- **#37** `query:Yurii Klymenko Kyiv Denmark` --`mentioned_in`--> `domain:uaf.ua` | conf=0.25 | sources=[web_search] | sha256=[`4e36f29688db`]
- **#38** `query:Yurii Klymenko Kyiv Denmark` --`mentioned_in`--> `domain:www.researchgate.net` | conf=0.25 | sources=[web_search] | sha256=[`4e36f29688db`]
- **#39** `query:Yurii Klymenko Kyiv Denmark` --`mentioned_in`--> `domain:en.wikipedia.org` | conf=0.25 | sources=[web_search] | sha256=[`4e36f29688db`]
- **#40** `query:Yurii Klymenko Kyiv Denmark` --`mentioned_in`--> `domain:ua.linkedin.com` | conf=0.25 | sources=[web_search] | sha256=[`4e36f29688db`]
- **#41** `query:Yurii Klymenko Kyiv Denmark` --`mentioned_in`--> `domain:www.linkedin.com` | conf=0.25 | sources=[web_search] | sha256=[`4e36f29688db`]
- **#42** `query:Yurii Klymenko Kyiv Denmark` --`mentioned_in`--> `domain:www.facebook.com` | conf=0.25 | sources=[web_search] | sha256=[`4e36f29688db`]
- **#43** `query:Yurii Klymenko Kyiv Denmark` --`mentioned_in`--> `domain:www.transfermarkt.co.uk` | conf=0.25 | sources=[web_search] | sha256=[`4e36f29688db`]
- **#47** `username:nonfake` --`has_profile`--> `profile:telegram:nonfake` | conf=0.25 | sources=[profile_enum] | sha256=[`d29cef3ed8da`]
- **#48** `profile:telegram:nonfake` --`links_to_domain`--> `domain:t.me` | conf=0.25 | sources=[profile_enum] | sha256=[`d29cef3ed8da`]
- **#49** `username:nonfake` --`mentions_handle`--> `username:howmuch` | conf=0.25 | sources=[profile_enum] | sha256=[`d29cef3ed8da`]
- **#50** `username:nonfake` --`mentions_handle`--> `username:kalloc` | conf=0.25 | sources=[profile_enum] | sha256=[`d29cef3ed8da`]
- **#52** `username:nonfake` --`owns_repo`--> `repo:nonfake/qwm` | conf=0.25 | sources=[code_host] | sha256=[`12c8cf8e0ae1`, `8f47e242674b`, `79089d037388`]
- **#53** `username:nonfake` --`owns_repo`--> `repo:nonfake/qwm-whitebox-secrets` | conf=0.25 | sources=[code_host] | sha256=[`12c8cf8e0ae1`, `8f47e242674b`, `79089d037388`]
- **#54** `username:nonfake` --`owns_repo`--> `repo:nonfake/qwm-pd-recon` | conf=0.25 | sources=[code_host] | sha256=[`12c8cf8e0ae1`, `8f47e242674b`, `79089d037388`]
_... 446 more leads omitted._

## Refuted & Filtered Noise

- noise `domain:yuraklymenko.github.io` (shared_infra)
- noise `domain:nonfake.github.io` (shared_infra)
- noise `domain:play.google.com` (shared_infra)
- noise `domain:qwenlm.github.io` (shared_infra)
- noise `domain:kim-yura.github.io` (shared_infra)

## Chain of Custody

| SHA-256 (12) | Family | Tier | Captured (UTC) | URL | Path | Integrity |
|---|---|---|---|---|---|---|
| `00689047fe91` | web_page | primary | `2026-12-16T09:30:31Z` | `https://www.youtube.com/@yurii_nonfake/about` | `.qwm/osint/nonfake/evidence/00689047fe9101e28d121eb5a87283c778ef7272ad5f05d6a5348d2165d7577e.html` | **OK** |
| `045e27c0b597` | profile_enum | primary | `2026-12-16T08:35:23Z` | `osint://username_enum/nonfake_beta_bot` | `.qwm/osint/nonfake/evidence/045e27c0b59738dcf6ce55c120951bb39b09074429421b1b50727bbac7cba56e.json` | **OK** |
| `05fa46032927` | media_artifact | primary | `2026-12-16T08:36:12Z` | `https://cdn4.telesco.pe/file/KC2cJR_8NzkmTbpkaHQ9PhHlgcgZuQaIHPti4pefGhPSbhsSuGPKU8AxCUlq4aJkTJItTM2Rw7nbwCBXuKOP9bwn7jFgXu8xaV7BKQ79iorPDqwQ1ILrSK7TqKUIjLW8XOMH9w1q48swgvij3lLvMnC5q1lPGEspEw1krwUvVueMyCaaBpURQ87BOQ_J2WUbQmXyEVY3JZKm6t3rEG_WeJVJxDhGcxqSd-KrSHRcZLxkqPa1WmlMuqTLcnrWXmepAdO0aNzdMohWeGkL8wLoVZ5qqJ7iDxoEw_y4cGquPN8S0h6-bM7cvsRmELFHnOj2ABMFodCA1p_-nehSrp-wFw.jpg` | `.qwm/osint/nonfake/evidence/05fa46032927d60c9d274699eea16dde61f107ceda2a61aa5693bb4b68ff5dd2.jpg` | **OK** |
| `10b22e99f6cd` | media_artifact | primary | `2026-12-16T11:09:00Z` | `https://cdn4.telesco.pe/file/X2BzpK2isIcJZBnoTVk_ipzUdK6wIAVGXKrtq7mAx0PSr-s0F9P6EQ8rTKjLPn92PHSZsHVGtucAFhFJNhmb7jrtuEe5noa4B6O-b3YwBa5VzgxnH-vvZNKios6nuXguJqf97xu1kFOFJEEtOSgdS4cPWZS3c2WiqpSHMKxJ3us0EGcWz6IDUSb4OoJgKr1XZnDVWka2-Xnxa74X6IB6OkEBIIk0MI0a1Fyhv9XXUD7GfORxwSkVsFcNTgRf8e-wc9zeUSFNN16OGgIPm08oBDZSmIBUYNtIIAfbVr8HojcbfWb9wsaoWWmsrO1UkA2ayuo3-e3Seo54rO9gNOpWTg.jpg` | `.qwm/osint/nonfake/evidence/10b22e99f6cd2befaedd875168a224cbe418c51c7733de9b1d7f469ae93582b3.jpg` | **OK** |
| `12c8cf8e0ae1` | code_host | primary | `2026-12-16T08:32:52Z` | `https://api.github.com/users/nonfake` | `.qwm/osint/nonfake/evidence/12c8cf8e0ae1ec42cfddf2744348d4e190fdd45bf42b1f28933882e75b1e6f00.json` | **OK** |
| `13d16e91b2c8` | profile_enum | primary | `2026-12-16T08:33:48Z` | `osint://username_enum/n0nfake` | `.qwm/osint/nonfake/evidence/13d16e91b2c8662b0cf4cf821dfcf7d4b908ae426c6263fbd19a81f7ec567e83.json` | **OK** |
| `1dd4c20d5bec` | web_search | secondary | `2026-12-16T09:16:53Z` | `https://html.duckduckgo.com/html/?q=nonfake%20medium%20article%20Copenhagen%20AI%20agents%20local%20LLMs` | `.qwm/osint/nonfake/evidence/1dd4c20d5bece86b475fd587c5997177b7cdd6ef62b8348014ba56947d64c8af.html` | **OK** |
| `1e83e5ba528b` | gitlab_api | primary | `2026-12-16T09:05:25Z` | `https://gitlab.com/api/v4/users?username=uraklimek` | `.qwm/osint/nonfake/evidence/1e83e5ba528bad4f1c1a45a2929debce4a2d5338d156cbe688cd36da5522238d.json` | **OK** |
| `20e91abca093` | web_page | primary | `2026-12-16T08:51:56Z` | `https://raw.githubusercontent.com/NoNFake/NoNFake/main/README.md` | `.qwm/osint/nonfake/evidence/20e91abca093f362fb6e94737c3f2a7a3b6a3849c80b4cae00d26e5aaa41ddf2.html` | **OK** |
| `21da5ef3dd26` | web_search | secondary | `2026-12-16T09:12:37Z` | `https://html.duckduckgo.com/html/?q=qwm_code%20telegram` | `.qwm/osint/nonfake/evidence/21da5ef3dd2603edee87be2dd40ac5769197682ed5612c00f1d440a9abcd61e8.html` | **OK** |
| `2bfa8d146500` | web_page | primary | `2026-12-16T08:32:38Z` | `https://t.me/s/howeverpossible` | `.qwm/osint/nonfake/evidence/2bfa8d1465003b6f8f6b006d0339e33ef6cd89f79efc8b7f55cb93a73c145eac.html` | **OK** |
| `2d9f6c893a02` | web_page | primary | `2026-12-16T09:14:09Z` | `https://t.me/s/qwm_code` | `.qwm/osint/nonfake/evidence/2d9f6c893a02acf1716699024bcf315218a819a11dc506a1c47da6ab71442f5a.html` | **OK** |
| `2e91f6739712` | username_enum | primary | `2026-12-16T09:04:47Z` | `osint://username_enum/klim__` | `.qwm/osint/nonfake/evidence/2e91f6739712d70b420a3c054696fc8341886e33a161652665e0c7023ce05ef1.json` | **OK** |
| `2fba89c35313` | web_page | primary | `2026-12-16T09:14:09Z` | `https://t.me/s/nonfake_beta_bot` | `.qwm/osint/nonfake/evidence/2fba89c35313c03d6c52d043d84c2d2cf8a45fb2802f183309f045dd69bffc93.html` | **OK** |
| `3040458b9362` | web_search | secondary | `2026-12-16T09:15:18Z` | `https://html.duckduckgo.com/html/?q=%22%D0%9A%D0%BB%D0%B8%D0%BC%D0%B5%D0%BD%D0%BA%D0%BE%20%D0%AE%D1%80%D1%96%D0%B9%22%20%D0%94%D0%A3%D0%86%D0%9A%D0%A2%20duikt` | `.qwm/osint/nonfake/evidence/3040458b9362ba4a3db6699a5bc9125b90a726d5f832eaaf19d0b3a76b6d4588.html` | **OK** |
| `3591b2977a71` | web_search | secondary | `2026-12-16T09:45:55Z` | `https://html.duckduckgo.com/html/?q=NoNFake%20uix-utils%20github` | `.qwm/osint/nonfake/evidence/3591b2977a713222c348360d4d48d6ba84c49c961b4a5b4f8adc57bdcf2f6b77.html` | **OK** |
| `383150611557` | web_search | secondary | `2026-12-16T09:12:35Z` | `https://html.duckduckgo.com/html/?q=%22NoNFake%22%20Denmark` | `.qwm/osint/nonfake/evidence/383150611557ef4ada9e3ba9935a6caea967a986a4983b41c50a15e3f0c9c38b.html` | **OK** |
| `391019d33966` | web_search | secondary | `2026-12-16T08:32:40Z` | `https://html.duckduckgo.com/html/?q=Yurii%20Klymenko%20Copenhagen` | `.qwm/osint/nonfake/evidence/391019d33966b5e3c49d7b6662b52fb2cbc90492f9326ceebac467bf331f70ba.html` | **OK** |
| `3f1457cf41ac` | web_page | primary | `2026-12-16T09:14:09Z` | `https://t.me/s/nonfake` | `.qwm/osint/nonfake/evidence/3f1457cf41ac6c70bc6d148d1b49cc0eb2d94aa5c1403b5b5179403a86991051.html` | **OK** |
| `41e5071ddc3c` | web_search | secondary | `2026-12-16T09:30:55Z` | `https://html.duckduckgo.com/html/?q=%22Yurii%20Klymenko%22%20transfermarkt%20footballer` | `.qwm/osint/nonfake/evidence/41e5071ddc3c79257a7ecf7418b26a9f2a9f9797b1c1057827fdb6aafef4cc9e.html` | **OK** |
| `44c55de8bb21` | web_search | secondary | `2026-12-16T09:13:57Z` | `https://html.duckduckgo.com/html/?q=Klymenko%20duikt.edu.ua%20%D0%94%D0%A3%D0%86%D0%9A%D0%A2%20%D1%81%D1%82%D1%83%D0%B4%D0%B5%D0%BD%D1%82` | `.qwm/osint/nonfake/evidence/44c55de8bb21ec1eca311ae8ba0dfadf48c931298da290f3d2dce184223ffca3.html` | **OK** |
| `45993d764a96` | profile_enum | primary | `2026-12-16T08:33:47Z` | `osint://username_enum/nnfake` | `.qwm/osint/nonfake/evidence/45993d764a96c9030beabd4eab6df7c987b731e2a03ab0ee503b2f94441b75e3.json` | **OK** |
| `4658735dcada` | web_search | secondary | `2026-12-16T09:12:59Z` | `https://html.duckduckgo.com/html/?q=%22Yurii%20Klymenko%22%20Copenhagen%20Ukraine%20developer` | `.qwm/osint/nonfake/evidence/4658735dcadaa7f52ecc7783dd8adab7e44ea5f1f0c4ec4c55328bae6035002a.html` | **OK** |
| `471b7dc0e07b` | web_search | secondary | `2026-12-16T09:16:40Z` | `https://html.duckduckgo.com/html/?q=nonfake%20github%20about-me%20Kyiv%20DUIKT%20Python%20internship` | `.qwm/osint/nonfake/evidence/471b7dc0e07b48cef9c54e650f758d7b50b0fa3f28770d03461a14df409c744c.html` | **OK** |
| `47f57cb28472` | web_page | primary | `2026-12-16T08:32:38Z` | `https://github.com/NoNFake` | `.qwm/osint/nonfake/evidence/47f57cb284720c2da6577133acefe3a074f0437a2c8be566a00997305ad91813.html` | **OK** |
| `4e36f29688db` | web_search | secondary | `2026-12-16T08:32:41Z` | `https://html.duckduckgo.com/html/?q=Yurii%20Klymenko%20Kyiv%20Denmark` | `.qwm/osint/nonfake/evidence/4e36f29688dbad73c36e0428f9cf45318d2657487c78814cfcf062192f5a05c4.html` | **OK** |
| `4f65a90a1ad3` | web_search | secondary | `2026-12-16T08:32:38Z` | `https://html.duckduckgo.com/html/?q=nonfake%20username` | `.qwm/osint/nonfake/evidence/4f65a90a1ad348679beff92b178af39079a6137cddcf35ef25565bf92a273059.html` | **OK** |
| `503c32af79c1` | web_search | secondary | `2026-12-16T08:34:00Z` | `https://html.duckduckgo.com/html/?q=%22nnfake%22` | `.qwm/osint/nonfake/evidence/503c32af79c12c03beec2d817c2adc883324df7dd1b041479638893ff80667e7.html` | **OK** |
| `55ad6bae4c6f` | media_artifact | primary | `2026-12-16T09:14:00Z` | `https://cdn4.telesco.pe/file/ZTEzzHy-iC4IqPnbskxzxjg4CRg_mAL4eVXnkjH9-7wfFD-zy2eOxwLk7QUA49hDcNuhrMCF2iOlA3HEdmvrq9tUWtfXp-6McoCEcwjavPbq73rwC8ughV81qnA1oZEhQfSiLZkYpPlzsPPdhmXzLYHs8ASv15JBhrAPmpiGckZKG3UjefUHgeES0-DQlDPjp8m0nlT4plXNzUFjHFMUw93ZHsOrS6baFwxtWHaKhpoesHFqHt9QRImvt92_Yx_xVKnwPM2oezQAlGS87NyXqdD7dCno8Ypfh96sF8m7I0Y93zM0-eQ0JNJSKcoybq8MCMFQAQ6boNe_MSm4tf8QSQ.jpg` | `.qwm/osint/nonfake/evidence/55ad6bae4c6f550868a9325c451b96b21e35bd443186d75533c7d3f6da23e80b.jpg` | **OK** |
| `59a62e715017` | web_search | secondary | `2026-12-16T09:46:48Z` | `https://html.duckduckgo.com/html/?q=QiBot%20yt-bot%20NoNFake%20github%20telegram%20bot` | `.qwm/osint/nonfake/evidence/59a62e7150170e2e409891fc1cfe564c4114ee7d663a4fe4c4e53d76a7371a0e.html` | **OK** |
| `5ab787680bdf` | web_search | secondary | `2026-12-16T08:35:45Z` | `https://html.duckduckgo.com/html/?q=%22NoNFake%22%20github%20yurii` | `.qwm/osint/nonfake/evidence/5ab787680bdf946623c9f90c238274d2a9efeffaa6ec5190fb0b8193e03c680e.html` | **OK** |
| `5afc6453a016` | web_search | secondary | `2026-12-16T08:37:21Z` | `https://html.duckduckgo.com/html/?q=no_n_fake%20github%20OR%20telegram%20OR%20instagram` | `.qwm/osint/nonfake/evidence/5afc6453a016da8715ee71e7d86f9a85537b3d3d4e941be22ed4fd2dbf0e9e96.html` | **OK** |
| `5b7b552182e5` | media_artifact | primary | `2026-12-16T08:34:36Z` | `https://avatars.githubusercontent.com/u/86575196?v=4` | `.qwm/osint/nonfake/evidence/5b7b552182e5ddc81a44deca1757a1db09cab2666100a14a9afc9e1d6b7603d1.png` | **OK** |
| `619543136172` | profile_enum | primary | `2026-12-16T09:04:47Z` | `osint://username_enum/uraklimek` | `.qwm/osint/nonfake/evidence/61954313617246ff2ad037d675b73ade4260086630b3e3bbce457adca37ef983.json` | **OK** |
| `634a3feca4ce` | web_search | secondary | `2026-12-16T09:06:40Z` | `https://html.duckduckgo.com/html/?q=uraklimek%20gmail%20leak%20OR%20paste%20OR%20forum` | `.qwm/osint/nonfake/evidence/634a3feca4ced78615b5791baa275c8e7bcfa89ffc4ca7b5a583659666ea9004.html` | **OK** |
| `667a7070652d` | web_page | primary | `2026-12-16T09:14:09Z` | `https://t.me/s/qwm_code?before=13` | `.qwm/osint/nonfake/evidence/667a7070652d9670ecc4c3b833be2601f255268df7e3cd63b6fbdcfe6e4b70ae.html` | **OK** |
| `66c6269733c6` | web_search | secondary | `2026-12-16T08:35:35Z` | `https://html.duckduckgo.com/html/?q=nonfakekyiv` | `.qwm/osint/nonfake/evidence/66c6269733c6c5f210087c6e272421344c4bceab81e44c5904006e85bb2a11e3.html` | **OK** |
| `6782851f0868` | media_artifact | primary | `2026-12-16T08:37:31Z` | `https://cdn4.telesco.pe/file/nSpg7x0zNjmPRQVNkqcsipzSNmSpSeOYb11dpE-ccgiKpGOHMx437i1EUBdCvpvivjZMIcUhBcqrtM0GgRg37CfKDdkWTRTrj00pXHachhNnKYrPcGc0HI9iRbHF_AnrsvYS4j25q2lM3DOhLtP4VHX_Gcc3rq4bEbWQGzqGc91-jxx70GvwvpnBHQolbxYHhfPV_LNmKW1IpB6POFzihxjSVFMYz6R7y5cK-Re2Y5gvvmzbGJGEcy0VeyEW1aFX9iWg_u7WlN_eRY9Tfkl7Xbz0jNnwdZUaNChHMjqKnmrtA2cEpXolLRHgl9Cthk9c9-nCpiyVbLnagxcQF0s7ZQ.jpg` | `.qwm/osint/nonfake/evidence/6782851f0868e8b3a8b179ae6c8cf5cf859bec79d8ec40ed505947aeac64474d.jpg` | **OK** |
| `67aa8979c77a` | web_page | primary | `2026-12-16T08:36:58Z` | `https://www.youtube.com/@yurii_nonfake` | `.qwm/osint/nonfake/evidence/67aa8979c77a49d34743c0d42c510d223522fb23b7ae6cc5daa3faa1f627c5cd.html` | **OK** |
| `681e69b40791` | web_search | secondary | `2026-12-16T08:49:22Z` | `https://html.duckduckgo.com/html/?q=leetcode.com/u/nonfake` | `.qwm/osint/nonfake/evidence/681e69b40791fdc3278a4d0488be349891f796674c7cdbcfea2de4bada3a6bdd.html` | **OK** |
| `6ac7898b4e07` | web_page | primary | `2026-12-16T09:14:09Z` | `https://t.me/s/uix_music_bot` | `.qwm/osint/nonfake/evidence/6ac7898b4e072caff17cc7707eb0c202f14039e52bc5d0b34d12a9c5943cf60c.html` | **OK** |
| `6b9f0dd381a3` | web_page | primary | `2026-12-16T09:14:09Z` | `https://t.me/s/yurii_photos?before=19` | `.qwm/osint/nonfake/evidence/6b9f0dd381a342a88a7e18665dc44308176f2fd6de2a30faf4b5ec5f0eda6244.html` | **OK** |
| `722d49b3333b` | username_enum | primary | `2026-12-16T09:04:47Z` | `osint://username_enum/uraklimeko` | `.qwm/osint/nonfake/evidence/722d49b3333ba96991ec2660afb9658ae3dc720e87511ccda1776f38e43fc656.json` | **OK** |
| `751ea549378f` | pgp_keyserver | primary | `2026-12-16T08:41:27Z` | `https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search=klymenko` | `.qwm/osint/nonfake/evidence/751ea549378f3ee5cc13e9cdf50a91e868d2496be9acb49ac04492981bf0d784.txt` | **OK** |
| `7652344e4a2a` | web_search | secondary | `2026-12-16T09:13:57Z` | `https://html.duckduckgo.com/html/?q=github%20%2286575196%22` | `.qwm/osint/nonfake/evidence/7652344e4a2a85967c789d46fdea408ab99213965448829adc5ef98ec6340fd4.html` | **OK** |
| `76cdfdf5faee` | username_enum | secondary | `2026-12-16T08:40:22Z` | `manual://observation` | `.qwm/osint/nonfake/evidence/76cdfdf5faee76de1f5197d1e8e5f9235fe108506ec49abd0ccf15708ccac7c5.txt` | **OK** |
| `79089d037388` | code_host | primary | `2026-12-16T09:04:38Z` | `https://api.github.com/users/nonfake` | `.qwm/osint/nonfake/evidence/79089d037388325b1687c0d0c9bb3f937f0f4e0ada0227a7688f4803b13899cb.json` | **OK** |
| `79699bbb99dc` | web_search | secondary | `2026-12-16T09:31:08Z` | `https://html.duckduckgo.com/html/?q=%22NoNFake%22%20Medium%20articles%20uraklimek` | `.qwm/osint/nonfake/evidence/79699bbb99dc086add792a3a928e97484d06d2734cfd29fb28a15651913efadf.html` | **OK** |
| `796d321e9461` | web_search | secondary | `2026-12-16T09:45:54Z` | `https://html.duckduckgo.com/html/?q=NoNFake%20yt-bot%20telegram%20github` | `.qwm/osint/nonfake/evidence/796d321e9461fa10f8be463d93a7eec880f1f87e847a647482a9755a9d57c5c3.html` | **OK** |
| `7a24b3d2afe9` | web_page | primary | `2026-12-16T08:33:12Z` | `https://gitlab.com/NoNFake` | `.qwm/osint/nonfake/evidence/7a24b3d2afe9a163a05c5f4c2f41e1d2ab2461170e638ea423d81e8a0c7b4ac8.html` | **OK** |
| `811184847bcb` | web_search | secondary | `2026-12-16T09:30:36Z` | `https://html.duckduckgo.com/html/?q=%22medium.com/%40uraklimek%22%20OR%20%22uraklimek.medium.com%22` | `.qwm/osint/nonfake/evidence/811184847bcbd7f6ad058d657e88ab9ebd317972cbb369ee339fef2a9feb1896.html` | **OK** |
| `863d09cb7fdd` | handle_variants | secondary | `2026-12-16T08:32:33Z` | `osint://handle_variants/nonfake` | `.qwm/osint/nonfake/evidence/863d09cb7fdd26ceb97f08c74c65ff80bb00d1719fe38c58a659108983930cc6.json` | **OK** |
| `89bae83aff9e` | web_page | primary | `2026-12-16T09:14:09Z` | `https://t.me/s/qwm_code?before=16` | `.qwm/osint/nonfake/evidence/89bae83aff9ee0125431312e7ffc007c76fa7f3a38a96198228e495bab080a40.html` | **OK** |
| `8b2706ebdfe8` | web_page | primary | `2026-12-16T09:14:09Z` | `https://t.me/s/yurii_photos` | `.qwm/osint/nonfake/evidence/8b2706ebdfe851bf7104f0a83f3585f7f01402bb9ce8ec52356bcb5647f664c6.html` | **OK** |
| `8d47b48810d7` | media_artifact | primary | `2026-12-16T09:14:00Z` | `https://cdn4.telesco.pe/file/SkMuvBZwfYh6jdo0Gib-IZRlsGvImRQq-ZGcMCg7iEJyipkfF3TJom8cvJDjuBvxYQKHSMt3AtfWDXxltOyG3eXgtwmUJddbzH5UeThcN_69GBnSnW6uBU6rvzbJbaEiKWVH9-sW3p3BAaCl3a8X2iFlG0SCxO0UPqANfHYMRf3AXGYZ5yHEriBjdWzzb0u2GMltzKdVwU6-DQgoJUwWKQpsXOLSBQWG7DQeu9rsdoCAuWFGaLgZnoIoR35VSUwTCjHXcdhiRnSAnOfRMWsMYhY19iQ7Sz5p0tcLwPpZMURrzl104pVUpTkPbaDl1EC1tVLuhMPnKr_9X-FMGnl6CQ.jpg` | `.qwm/osint/nonfake/evidence/8d47b48810d7cc16c091e7c3778a4f49392b30a4c1d31afbe5ec52578a305467.jpg` | **OK** |
| `8f47e242674b` | code_host | primary | `2026-12-16T08:35:26Z` | `https://api.github.com/users/nonfake` | `.qwm/osint/nonfake/evidence/8f47e242674bed37fb39fa0f26c0e57cb27ed1338e5de0f0d5b81d31450e8e26.json` | **OK** |
| `900b59fa9db4` | pgp_keyserver | primary | `2026-12-16T08:41:29Z` | `https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search=yurii` | `.qwm/osint/nonfake/evidence/900b59fa9db4aff33e8caf8ebc4d34030378bebc8e3770f528a69096961a40ef.txt` | **OK** |
| `92f70f3659c1` | gitlab | primary | `2026-12-16T08:35:00Z` | `https://gitlab.com/api/v4/users?username=NoNFake` | `.qwm/osint/nonfake/evidence/92f70f3659c154af99be1505eed7651819649408344ac0da3510c8abee74fb70.json` | **OK** |
| `93765120359a` | web_search | secondary | `2026-12-16T08:32:39Z` | `https://html.duckduckgo.com/html/?q=%22nonfake%22%20github` | `.qwm/osint/nonfake/evidence/93765120359a928e5e573dd61b11181b70de01d74885bfade4b0e235fa651cb8.html` | **OK** |
| `93cd5bdc21b2` | web_search | secondary | `2026-12-16T09:14:12Z` | `https://html.duckduckgo.com/html/?q=%22State%20University%20of%20Information%20and%20Communication%20Technologies%22%20Klymenko%20Denmark%20linkedin` | `.qwm/osint/nonfake/evidence/93cd5bdc21b21daceff308b270558df86b9528639df6781ffbcafcd8af1a71b1.html` | **OK** |
| `95c5aaea54d6` | media_artifact | primary | `2026-12-16T08:36:21Z` | `https://cdn1.telesco.pe/file/Lods7tSJoZ2YyW6Fu8SlaUFQT9o8Wh4Dvz1NQMb73e0daC9mxnbAndJtD8am43yxwQnOyAjCyvGoo_AKt346nAGppaWQMWTbpnGAEd3EuBejccUa3HcXwg0f4m8mMHycwcAqXDp44DgH8hpfq3g47EYxz7TBj9WdQKLS8Hk674w8p3gjFiytjbvn7RPulY7hNLAwIS8HxbbpB6UYbWe2zSqAgu8J4IGQPGfXn2Yz_qsr2ljj_1P58rB-5VpjeaTex4G1ebZcjUCOjCO5hcSTqEGzdTclMvkfZwjYszHsUvAmQCNTY_K1SP_eoHtt5ebcLhaA74_l-HP-_w0m5V8yTQ.jpg` | `.qwm/osint/nonfake/evidence/95c5aaea54d6b70c2d14944d42056a5fa756e0a808fa973eff63d04ab78cb5c6.jpg` | **OK** |
| `9717e623db07` | web_page | primary | `2026-12-16T09:05:00Z` | `https://medium.com/@uraklimek` | `.qwm/osint/nonfake/evidence/9717e623db0749ce3b618d92ecadbfed33d5d2385567798427b0be58873310f7.html` | **OK** |
| `971d931c35a8` | web_search | secondary | `2026-12-16T08:37:20Z` | `https://html.duckduckgo.com/html/?q=%22nnfake%22%20telegram%20channel` | `.qwm/osint/nonfake/evidence/971d931c35a88f781c8928f7f1acbf28e89ff0011db1c621ca112b0966fac1e8.html` | **OK** |
| `98661ac9c094` | git_commit | primary | `2026-12-16T08:41:27Z` | `git://qwm` | `.qwm/osint/nonfake/evidence/98661ac9c0947ec93983fa28f05f57db6fd9f34648f0f6b50885e8c86121f5e9.txt` | **OK** |
| `9cf9111ff779` | web_search | secondary | `2026-12-16T09:46:49Z` | `https://html.duckduckgo.com/html/?q=site%3At.me%20uix_music_bot%20QiBot` | `.qwm/osint/nonfake/evidence/9cf9111ff7793f61192a4c0e61c62463ced3b9a3493e1d348be4adcc7a6a8ac8.html` | **OK** |
| `a389a9c58256` | web_page | primary | `2026-12-16T09:07:37Z` | `https://www.youtube.com/@yurii_nonfake/videos` | `.qwm/osint/nonfake/evidence/a389a9c5825695dee8c044f283e525066951820c0d60632b1199c7ac375b90c5.html` | **OK** |
| `a4c013c81f36` | media_artifact | primary | `2026-12-16T11:09:00Z` | `https://cdn4.telesco.pe/file/gfOLj2NbUkgy2BLQZ_iULow2VlUo0rsUm4NX6fgmglYnYrPnRyq5b_j7cpghPqgIyqR-Oh1RHMCYuuGZQ-2OfmxWvAxOiv5kb9F7XO4YJ3q1P1PICpF2y4Hb2aXPIxhq7xKDeNKzbpnzoQIBdBQVDqa8mn2FYKWnQ0FRS4ZXi_IW9f9B6YR7LY0RTeHXjCI86IMtP9Alo1Ziu4o9Kma407gjUAODei_ldI52831UF8qKLXRcNK5QK-NkWWwCcjAWQkZRTAs-k1iv4ZYH3_xcWFNx819GsFQSjlFszNJQXMdZUfG1Esnhh9A3IdNKb-hsJFfdhP6DcFhtZIXuGSiM3A.jpg` | `.qwm/osint/nonfake/evidence/a4c013c81f36b9d70759e74a6ec5a9cc392cd43be28ce6e7662e10b4fa60045b.jpg` | **OK** |
| `a56270b20b8f` | web_page | primary | `2026-12-16T09:12:48Z` | `https://www.madewithlaya.com/builds/job-classifier-search-denmark` | `.qwm/osint/nonfake/evidence/a56270b20b8faae89e95995e0bf872186832df76d99d94edad332284594ee62c.html` | **OK** |
| `a6ed674b03fd` | media_artifact | primary | `2026-12-16T09:14:00Z` | `https://cdn4.telesco.pe/file/YhmVz7_vtVMu-nsZHTFn54-mG41U8sZWx2VFoVoAfIlwqO48gMa5XC-IQpQQNoWb1Rm7iNBfkJaNrl08ZGUiGD3Z_A8fD4e8pCFX2ZrMLrA6egXWWwu9DMiyeFfeqZGSAtBjA23feKIrML-3DerDKwcwZEZ3gdGmIG0-UMm9SKS4lsigCMeO3mo1KUFLDX4njhUj-uIoFgkJlOHjOEzzebqG262J6bOEedJBuOg-ym6Ju_9Pb31GTK0KFmntigwd2aNaKtKAVnG9QOAw7ngtHsiLxnnSh9bhlHaVreajOFoGzhogggS-VZ4fNVkVIgufhR0dVvmvZ-h9uIny-uVD_Q.jpg` | `.qwm/osint/nonfake/evidence/a6ed674b03fdf912449102680278a69628219a1e9e3d3fb145644733c6c91d6a.jpg` | **OK** |
| `a7637605ca53` | web_search | secondary | `2026-12-16T09:33:42Z` | `https://html.duckduckgo.com/html/?q=%22%40yurii_nonfake%22` | `.qwm/osint/nonfake/evidence/a7637605ca53c529748a321064ff6679f24e764b1553ed01513a5f73cde50ae0.html` | **OK** |
| `a7c564cfb29e` | media_artifact | primary | `2026-12-16T08:55:38Z` | `https://cdn4.telesco.pe/file/RYEw3TN_-QPNKr8zukTRHpCCSvi4zgkv3nSTsLrYKJO20o1ncnsununiNMScfcjbtPUsLrQAnI9iRWGVn46pmeQopwUT7ac0SD_LH_r99R6fM-sUpvF8btLtOPD6acVDh7CGCJeRarKtB9R04rSZJDiv01m_lYP4VLI65s9omb5J6oFni8br9yNbB6ZDi6XYWlJOwfupdISK3rgKtWF4S8rY9HGEptX3C8jp99kl2LHbnvJbd55J825wineoGfHwGIjkcVjogm0zrAnzo5I14QXyAPUUIYnYjERm-gpqHXc2ptGzIUe1Gl5E_bxxqA5GcSaar7UKoxBMYunrpQUnUw.jpg` | `.qwm/osint/nonfake/evidence/a7c564cfb29e5cd10e2c854db34ce5d2f9d4b0f0e7e39e0305fab5a097f14346.jpg` | **OK** |
| `a7e2a14120a7` | username_enum | primary | `2026-12-16T09:04:47Z` | `osint://username_enum/ura_klymenko` | `.qwm/osint/nonfake/evidence/a7e2a14120a71ec80f270e2065e22777351024166ca10e2db0b44eb347f5b610.json` | **OK** |
| `add4b38b5f92` | media_artifact | primary | `2026-12-16T08:40:46Z` | `https://cdn4.telesco.pe/file/E4_x0PoZRrEc55UQX4e_SUicHikwSmaolMs_klaxSEg3MX_JvHrh4ak1MfD20AjBNzNusZli2gKcWsS6v29QqF4vonUUxkmCqvz4jaC00UruPpOanwEwTmcgd32CApjS8zwIq1t_SwRFxHqBbOad_4CoCaExJ7cQhVU2oeShscP2Bj2qSf_Fn5qwUyw5U2PEUcgjUTo2sZVyXEl5Z_frrfCwhX-xflcHVooa0_S-7aJD082aiURQvaUB88M9MkcIANCjJG9nE6CJZU2In6Y90lWm4sUYsq2uhdns4MPIQltAyxkYhomgRZNJmBwmCyrwvGCZz4LOBubpYL61JI2Ecw.jpg` | `.qwm/osint/nonfake/evidence/add4b38b5f92e8def640954bfb42289e72bd94487c2a68e886f323371dbb311c.jpg` | **OK** |
| `af11adaaa119` | web_search | secondary | `2026-12-16T09:46:50Z` | `https://html.duckduckgo.com/html/?q=site%3Agithub.com%20NoNFake%20uix-utils%20yt-bot` | `.qwm/osint/nonfake/evidence/af11adaaa119734f6e8129fb1d695205c507000dbd5f952c14f8bd7837ae58e1.html` | **OK** |
| `b64de98709f8` | web_search | secondary | `2026-12-16T09:35:09Z` | `https://html.duckduckgo.com/html/?q=yuraklymenko.github.io%20website%20software%20development%20web%20app` | `.qwm/osint/nonfake/evidence/b64de98709f85b100fe05421c474e79e965949f1d070bbaf3a41d99faaef965f.html` | **OK** |
| `b8433dd337bc` | git_commit | primary | `2026-12-16T08:56:47Z` | `git://github.com/NoNFake/Binary-AI` | `.qwm/osint/nonfake/evidence/b8433dd337bc4e3a4dcdc8ee6eea465cc2c93b6678b33df8f2e5ce9070eb5aea.txt` | **OK** |
| `b99555598093` | media_artifact | primary | `2026-12-16T09:05:38Z` | `https://avatars.githubusercontent.com/u/42275688?v=4` | `.qwm/osint/nonfake/evidence/b995555980933bbd7b518dd5afb3aea477990f2131bea8626ddde8340e495e00.png` | **OK** |
| `baf009f0bf09` | web_search | secondary | `2026-12-16T09:12:54Z` | `https://html.duckduckgo.com/html/?q=%22duikt.edu.ua%22%20nonfake` | `.qwm/osint/nonfake/evidence/baf009f0bf09bd0326e4f62004b3f511ab89d7fa1c08d9e64b24d875cbf7aaa2.html` | **OK** |
| `bdee5be0cfad` | username_enum | primary | `2026-12-16T09:04:47Z` | `osint://username_enum/klim__._` | `.qwm/osint/nonfake/evidence/bdee5be0cfad2671cae2e8b4858347397e0e2b0c0b0f8d8571729e351002e66e.json` | **OK** |
| `be2a176dd01a` | web_page | primary | `2026-12-16T09:14:09Z` | `https://t.me/s/qwm_code?before=20` | `.qwm/osint/nonfake/evidence/be2a176dd01a1b7f9ecf534b36d29bded5c2f7930eeae6380312a013dcd8633d.html` | **OK** |
| `c21660dc242d` | profile_enum | primary | `2026-12-16T09:04:55Z` | `osint://username_enum/klymenko` | `.qwm/osint/nonfake/evidence/c21660dc242dbfdea6e1fda59d3994999104f804ac63cdcd62015ca30cf4b187.json` | **OK** |
| `c24ec863d419` | web_search | secondary | `2026-12-16T09:12:36Z` | `https://html.duckduckgo.com/html/?q=nonfake%20jobnet%20jobindex%20Denmark` | `.qwm/osint/nonfake/evidence/c24ec863d41976619ba16a0ed586c5fdda66c129112340a7657f7a20ecbadaff.html` | **OK** |
| `c3da854ab9ac` | web_page | primary | `2026-12-16T09:04:37Z` | `https://leetcode.com/u/nonfake/` | `.qwm/osint/nonfake/evidence/c3da854ab9acedd7922dca876839a85e94eaa7b1a0879b56ed01785593e3e36c.html` | **OK** |
| `cdc8e98a5f85` | web_search | secondary | `2026-12-16T09:35:10Z` | `https://html.duckduckgo.com/html/?q=github.com/YuraKlymenko%20repositories%20angular%20node` | `.qwm/osint/nonfake/evidence/cdc8e98a5f85270f777212d1e063efdce0ce51397df1252be5af4e03519c0fb1.html` | **OK** |
| `d29cef3ed8da` | profile_enum | primary | `2026-12-16T08:32:41Z` | `osint://username_enum/nonfake` | `.qwm/osint/nonfake/evidence/d29cef3ed8da9435f1a0aa458f96968e3ca11fea05245fe8f8a04e66681a0c25.json` | **OK** |
| `d47acbdaaabb` | web_search | secondary | `2026-12-16T09:12:35Z` | `https://html.duckduckgo.com/html/?q=yurii%20klymenko%20DUIKT%20Copenhagen` | `.qwm/osint/nonfake/evidence/d47acbdaaabb7312647248a0a8f3af987dbe9aa7f505bb2734afdbed7e92bb5f.html` | **OK** |
| `d5c1da76a38d` | profile_enum | primary | `2026-12-16T09:04:51Z` | `osint://username_enum/yuraklymenko` | `.qwm/osint/nonfake/evidence/d5c1da76a38d257652afde371adbd883511f9370e9a41d5ef3f7862c2911fe4a.json` | **OK** |
| `d8cf4ed33b27` | web_search | secondary | `2026-12-16T09:45:54Z` | `https://html.duckduckgo.com/html/?q=QiBot%20telegram%20NoNFake%20uix` | `.qwm/osint/nonfake/evidence/d8cf4ed33b272b9bb8911587ba9067375e6f8f5bbfa004e52e80ba21ecbb40a6.html` | **OK** |
| `d90949ced03f` | web_page | primary | `2026-12-16T08:32:53Z` | `https://nonfake.github.io/about-me/` | `.qwm/osint/nonfake/evidence/d90949ced03f9f4d0bebb62330ed15c53ebd101160f20c3137f7a95515ecad87.html` | **OK** |
| `dd770880bfb8` | profile_enum | primary | `2026-12-16T08:55:24Z` | `osint://username_enum/qwm_code` | `.qwm/osint/nonfake/evidence/dd770880bfb81422b001bf7b9f7194e3d3fae390b25e735e2bec958e79d7d0d0.json` | **OK** |
| `dec64c28570d` | git_commit | primary | `2026-12-16T09:05:00Z` | `git://github.com/NoNFake/<repo>.git (47 non-fork repos, git log --all)` | `.qwm/osint/nonfake/evidence/dec64c28570d77e97951f4514d8de5efb6effc3b5216099099e1bd75fd14fdac.txt` | **OK** |
| `dfcad5857163` | web_page | primary | `2026-12-16T09:14:09Z` | `https://t.me/s/qwm_code?after=24` | `.qwm/osint/nonfake/evidence/dfcad585716366cf9798898dbd744cc1fc8ed162e82730605b4eeafe3349cd57.html` | **OK** |
| `e330f0bc8f2f` | profile_page | primary | `2026-12-16T08:35:46Z` | `https://t.me/howeverpossible` | `.qwm/osint/nonfake/evidence/e330f0bc8f2f0551f46cb221a0a0e46a81812a593701d5603141646c6a8d014f.txt` | **OK** |
| `e5ff66bd3df1` | web_search | secondary | `2026-12-16T09:12:49Z` | `https://html.duckduckgo.com/html/?q=%22nonfake%22%20Copenhagen%20Python%20developer` | `.qwm/osint/nonfake/evidence/e5ff66bd3df1f7b0495fdb0e0b6094af69afcfd651ee7d97679c2b5ee40c56bb.html` | **OK** |
| `efd46c34042f` | web_search | secondary | `2026-12-16T08:35:25Z` | `https://html.duckduckgo.com/html/?q=n0nfake` | `.qwm/osint/nonfake/evidence/efd46c34042f0b78a09ff1bf20dae3200763510fe0450c7c04ac311fddb4f6c1.html` | **OK** |
| `f887654dbce6` | web_search | secondary | `2026-12-16T08:35:30Z` | `https://html.duckduckgo.com/html/?q=nonfake_ua` | `.qwm/osint/nonfake/evidence/f887654dbce6951808894848d2be6244116e3f6d5163e02edd8104f24f56c9ab.html` | **OK** |
| `fe63b3ca91ac` | username_enum | secondary | `2026-12-16T08:40:22Z` | `manual://observation` | `.qwm/osint/nonfake/evidence/fe63b3ca91ace689cb20830b91d1404241838811b0b1198d3f94fe39769736f4.txt` | **OK** |
