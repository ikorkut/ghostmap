# Türkçe metinler: inceleme listesi

Durum: drafted by AI, reviewed by İdil.
İncelenmesi bekleyen yeni metinler: 166 (⏳ ile işaretli).

Bu dosya `tr.json` ve `en.json` dosyalarından üretilir; elle değiştirilmez. Düzeltmeler
`src/ghostmap/i18n/tr.json` dosyasına yazılır. `{fields}` gibi parçaların yerine raporda değer gelir;
bunlara ek eklenmez.

## Bulgu başlıkları ve açıklamaları

| Anahtar | English | Türkçe |
|---|---|---|
| `finding.user_data.title` | User data can be read without logging in | Kullanıcı verileri oturum açmadan okunabiliyor |
| `finding.user_data.description` ⏳ | The server sends user records to anyone who asks. These fields with sensitive names are filled: {fields}. GhostMap does not store the values; it records only their shape (for example, an MD5-like hash), so it cannot confirm what they contain. | Sunucu, kullanıcı kayıtlarını isteyen herkese gönderiyor. Hassas adlı şu alanlar dolu: {fields}. GhostMap değerleri saklamaz; yalnızca biçimlerini kaydeder (örneğin MD5'e benzeyen bir hash), bu yüzden içeriklerini doğrulayamaz. |
| `finding.security_answers.title` | Answers to security questions are public | Güvenlik sorularının cevapları herkese açık |
| `finding.security_answers.description` | The public configuration of the application contains these filled fields: {fields}. Answers to security questions are often used to reset a password, so they belong on the server only. | Uygulamanın herkese açık yapılandırmasında şu dolu alanlar var: {fields}. Güvenlik sorularının cevapları çoğu zaman parola sıfırlamada kullanılır, bu yüzden yalnızca sunucuda durmalıdır. |
| `finding.sensitive_fields.title` | Fields with sensitive names can be read without logging in | Hassas adlı alanlar oturum açmadan okunabiliyor |
| `finding.sensitive_fields.description` | The server sends these filled fields, whose names suggest sensitive data, to anyone who asks: {fields}. | Sunucu, adı hassas veri düşündüren şu dolu alanları isteyen herkese gönderiyor: {fields}. |
| `finding.empty_sensitive_fields.title` | A response has sensitive fields, but they are empty | Bir yanıtta hassas alanlar var, ama boşlar |
| `finding.empty_sensitive_fields.description` | The server sends fields whose names suggest sensitive data to anyone who asks. No filled one was seen. | Sunucu, adı hassas veri düşündüren alanları isteyen herkese gönderiyor. Dolu olan görülmedi. |
| `finding.verbose_errors.title` | Error pages reveal how the server is built | Hata sayfaları sunucunun iç yapısını gösteriyor |
| `finding.verbose_errors.description` | When something goes wrong, the server answers with a stack trace: file paths, line numbers and names of the software. An unknown address is enough to see it. | Bir hata olduğunda sunucu stack trace ile yanıt veriyor: dosya yolları, satır numaraları ve yazılım adları. Bunu görmek için bilinmeyen bir adres yeterli. |
| `finding.framework_version.title` | Error pages name the framework and its version | Hata sayfaları framework adını ve sürümünü yazıyor |
| `finding.framework_version.description` | These error pages contain no stack trace, but they show the name and version of the framework. | Bu hata sayfalarında stack trace yok, ama framework'ün adı ve sürümü görünüyor. |
| `finding.no_csp.title` | The browser gets no rules about which scripts may run | Tarayıcıya hangi betiklerin çalışabileceği söylenmiyor |
| `finding.no_csp.description` | The pages are sent without an enforced Content-Security-Policy (CSP). If somebody manages to inject a script, nothing else in the browser stops it. | Sayfalar, uygulanan bir Content-Security-Policy (CSP) olmadan gönderiliyor. Biri araya betik sokmayı başarırsa, tarayıcıda onu durduracak başka bir şey yok. |
| `finding.weak_csp_scripts.title` | The script rules of the CSP are too weak | CSP'nin betik kuralları çok zayıf |
| `finding.weak_csp_scripts.description` | A Content-Security-Policy (CSP) exists, but its rules for scripts do not stop an injected script. | Bir Content-Security-Policy (CSP) var, ama betik kuralları araya sokulan bir betiği durdurmuyor. |
| `finding.no_object_src.title` | The CSP does not restrict plugins | CSP eklentileri kısıtlamıyor |
| `finding.no_object_src.description` | The Content-Security-Policy has neither `object-src` nor `default-src`. | Content-Security-Policy içinde ne `object-src` ne de `default-src` var. |
| `finding.broad_object_src.title` | The CSP allows plugins from almost anywhere | CSP eklentilere neredeyse her yerden izin veriyor |
| `finding.broad_object_src.description` | The `object-src` rule of the Content-Security-Policy contains a very broad source. | Content-Security-Policy içindeki `object-src` kuralı çok geniş bir kaynak içeriyor. |
| `finding.no_base_uri.title` | The CSP does not protect the base address of the page | CSP sayfanın temel adresini korumuyor |
| `finding.no_base_uri.description` | The Content-Security-Policy has no `base-uri`, so injected HTML could redirect relative addresses. | Content-Security-Policy içinde `base-uri` yok; araya sokulan HTML, göreli adresleri başka yere yönlendirebilir. |
| `finding.broad_base_uri.title` | The CSP allows almost any base address | CSP neredeyse her temel adrese izin veriyor |
| `finding.broad_base_uri.description` | The `base-uri` rule of the Content-Security-Policy contains a very broad source. | Content-Security-Policy içindeki `base-uri` kuralı çok geniş bir kaynak içeriyor. |
| `finding.no_nosniff.title` | Browsers may guess the type of a file | Tarayıcı dosya türünü tahmin edebiliyor |
| `finding.no_nosniff.description` | The header `X-Content-Type-Options` is missing or has no valid value. | `X-Content-Type-Options` başlığı yok veya geçerli bir değeri yok. |
| `finding.no_frame_protection.title` | Other sites can show these pages inside their own | Başka siteler bu sayfaları kendi içinde gösterebiliyor |
| `finding.no_frame_protection.description` | Neither `X-Frame-Options` nor the CSP rule `frame-ancestors` restricts framing. | Ne `X-Frame-Options` ne de CSP kuralı `frame-ancestors` çerçeve içinde göstermeyi kısıtlıyor. |
| `finding.no_permissions_policy.title` | Unused browser features are not switched off | Kullanılmayan tarayıcı özellikleri kapatılmamış |
| `finding.no_permissions_policy.description` | The header `Permissions-Policy` is missing, so the pages do not restrict features such as camera or location. | `Permissions-Policy` başlığı yok; sayfalar kamera veya konum gibi özellikleri kısıtlamıyor. |
| `finding.no_referrer_policy.title` | The pages do not say how much of their address they share | Sayfalar, adreslerinin ne kadarını paylaşacağını belirtmiyor |
| `finding.no_referrer_policy.description` | The header `Referrer-Policy` is missing. Current browsers then use a safe default, so the risk is low. | `Referrer-Policy` başlığı yok. Güncel tarayıcılar bu durumda güvenli bir varsayılan kullanır, bu yüzden risk düşük. |
| `finding.unsafe_referrer_policy.title` | Full page addresses are sent to other sites | Sayfa adresinin tamamı başka sitelere gönderiliyor |
| `finding.unsafe_referrer_policy.description` | The header `Referrer-Policy` has a value that switches off the safe default of browsers. | `Referrer-Policy` başlığının değeri, tarayıcıların güvenli varsayılanını kapatıyor. |
| `finding.session_cookie_httponly.title` | Scripts can read the session cookie | Betikler oturum çerezini okuyabiliyor |
| `finding.session_cookie_httponly.description` | A cookie that looks like a session cookie has no `HttpOnly`. | Oturum çerezine benzeyen bir çerezde `HttpOnly` yok. |
| `finding.cookie_httponly.title` | Scripts can read a cookie | Betikler bir çerezi okuyabiliyor |
| `finding.cookie_httponly.description` | A cookie has no `HttpOnly`. Its name does not suggest a session. | Bir çerezde `HttpOnly` yok. Adı bir oturum çerezine benzemiyor. |
| `finding.session_cookie_samesite_none.title` | The session cookie is sent with requests from other sites | Oturum çerezi başka sitelerden gelen isteklerle gönderiliyor |
| `finding.session_cookie_samesite_none.description` | A cookie that looks like a session cookie is set with `SameSite=None`. | Oturum çerezine benzeyen bir çerez `SameSite=None` ile ayarlanmış. |
| `finding.cookie_samesite_none.title` | A cookie is sent with requests from other sites | Bir çerez başka sitelerden gelen isteklerle gönderiliyor |
| `finding.cookie_samesite_none.description` | A cookie is set with `SameSite=None`. Its name does not suggest a session. | Bir çerez `SameSite=None` ile ayarlanmış. Adı bir oturum çerezine benzemiyor. |
| `finding.cookie_samesite.title` | A cookie does not say whether other sites may use it | Bir çerez, başka sitelerin onu kullanıp kullanamayacağını belirtmiyor |
| `finding.cookie_samesite.description` | A cookie has no valid `SameSite`. What happens then depends on the browser. | Bir çerezde geçerli bir `SameSite` yok. Bu durumda ne olacağı tarayıcıya bağlı. |
| `finding.cookie_domain.title` | A cookie is also sent to subdomains | Bir çerez alt alan adlarına da gönderiliyor |
| `finding.cookie_domain.description` | A cookie has a `Domain` attribute, so it is sent to more hosts than necessary. | Bir çerezde `Domain` özelliği var, bu yüzden gerekenden çok sunucuya gönderiliyor. |
| `finding.cookie_secure.title` | A cookie is also sent without encryption | Bir çerez şifresiz bağlantıda da gönderiliyor |
| `finding.cookie_secure.description` | A cookie has no `Secure`. The target itself is served over HTTP. | Bir çerezde `Secure` yok. Hedefin kendisi de HTTP üzerinden sunuluyor. |
| `finding.any_origin.title` | Any website may read the responses of the server | Her web sitesi sunucunun yanıtlarını okuyabiliyor |
| `finding.any_origin.description` | The CORS header allows every origin (`*`). Browsers send no cookies in this case, so the risk is low for data that is public anyway. | CORS başlığı her origin'e izin veriyor (`*`). Tarayıcılar bu durumda çerez göndermez; zaten herkese açık olan veriler için risk düşük. |
| `finding.wildcard_credentials.title` | The CORS settings contradict each other | CORS ayarları birbiriyle çelişiyor |
| `finding.wildcard_credentials.description` | The server allows every origin (`*`) and credentials at the same time. Browsers reject this combination. | Sunucu aynı anda hem her origin'e (`*`) hem de credentials kullanımına izin veriyor. Tarayıcılar bu birleşimi reddeder. |
| `finding.null_credentials.title` | Other sites may read data of logged-in users | Başka siteler oturum açmış kullanıcıların verisini okuyabiliyor |
| `finding.null_credentials.description` | The CORS headers allow the origin `null` together with credentials. Any site can create a page with this origin. | CORS başlıkları `null` origin'ine credentials ile birlikte izin veriyor. Her site bu origin'e sahip bir sayfa oluşturabilir. |
| `finding.null_origin.title` | Sandboxed pages may read the responses | Sandbox içindeki sayfalar yanıtları okuyabiliyor |
| `finding.null_origin.description` | The CORS header allows the origin `null`, without credentials. | CORS başlığı `null` origin'ine izin veriyor, ama credentials yok. |
| `finding.several_origins.title` | The server sends several contradicting CORS headers | Sunucu çelişen birden çok CORS başlığı gönderiyor |
| `finding.several_origins.description` | Browsers reject an answer with more than one `Access-Control-Allow-Origin` header. | Tarayıcılar birden çok `Access-Control-Allow-Origin` başlığı olan bir yanıtı reddeder. |
| `finding.unprotected_cache.title` | A sensitive response may stay in a cache | Hassas bir yanıt önbellekte kalabilir |
| `finding.unprotected_cache.description` | A response with sensitive fields does not forbid storing it. | Hassas alanlar içeren bir yanıt, saklanmasını yasaklamıyor. |
| `finding.challenge_answer.title` | The captcha sends its own answer along | Captcha kendi cevabını da gönderiyor |
| `finding.challenge_answer.description` | The response with the captcha question also contains a filled answer field. A script can read it without solving anything. | Captcha sorusunu içeren yanıtta dolu bir cevap alanı da var. Bir betik, hiçbir şey çözmeden onu okuyabilir. |
| `finding.app_version.title` | Anyone can read the version of the application | Uygulamanın sürümünü herkes okuyabiliyor |
| `finding.app_version.description` | An endpoint returns the version of the application without a session. | Bir uç nokta, uygulamanın sürümünü oturum açmadan döndürüyor. |
| `finding.server_version.title` | The server names its software and version | Sunucu, yazılımının adını ve sürümünü bildiriyor |
| `finding.server_version.description` | A response header shows the software of the server with a version number. | Bir yanıt başlığı, sunucunun yazılımını sürüm numarasıyla gösteriyor. |
| `finding.server_name.title` | The server names its software | Sunucu, yazılımının adını bildiriyor |
| `finding.server_name.description` | A response header shows the software of the server, without a version number. | Bir yanıt başlığı, sunucunun yazılımını sürüm numarası olmadan gösteriyor. |
| `finding.source_map.title` | The original source code can be downloaded | Özgün kaynak kod indirilebiliyor |
| `finding.source_map.description` | The source map of the main script can be read by anyone. | Ana betiğin source map dosyasını herkes okuyabiliyor. |
| `finding.directory_listing.title` ⏳ | Directory listing | Dizin listesi |
| `finding.directory_listing.description` ⏳ | The server lists the files of a folder to anyone. GhostMap recorded only their names and never requested the files. | Sunucu bir klasördeki dosyaları herkese listeliyor. GhostMap yalnızca adlarını kaydetti, dosyaları hiç istemedi. |
| `finding.weak_password_hashing.title` ⏳ | Weak password hashing | Zayıf parola özeti |
| `finding.weak_password_hashing.description` ⏳ | Password fields hold values that look like MD5 or SHA-1 hashes: {fields}. Such hashes are fast to crack. | Parola alanlarında MD5 ya da SHA-1 özetine benzeyen değerler var: {fields}. Bu tür özetler hızla kırılabilir. |
| `finding.user_data.description_without_shapes` ⏳ | The server sends user records to anyone who asks. These fields with sensitive names are filled: {fields}. GhostMap does not store the values. | Sunucu, kullanıcı kayıtlarını isteyen herkese gönderiyor. Hassas adlı şu alanlar dolu: {fields}. GhostMap değerleri saklamaz. |
| `finding.redirect_allowlist.title` ⏳ | Redirect allowlist | Yönlendirme izin listesi |
| `finding.redirect_allowlist.description.one` ⏳ | The redirect allowlist accepts {count} external destination; review whether it is still needed. | Yönlendirme izin listesi {count} dış hedefi kabul ediyor; hâlâ gerekip gerekmediğini gözden geçirin. |
| `finding.redirect_allowlist.description.other` ⏳ | The redirect allowlist accepts {count} external destinations; review whether each is still needed. | Yönlendirme izin listesi {count} dış hedefi kabul ediyor; her birinin hâlâ gerekip gerekmediğini gözden geçirin. |

## Çözüm önerileri (T-REM)

| Anahtar | English | Türkçe |
|---|---|---|
| `remediation.T-REM-1.principle` | Require a session for the endpoint. Return only the fields that the page needs, chosen with an allow-list; never return the complete user record. | Uç nokta için oturum şartı koyun. Yalnızca sayfanın ihtiyaç duyduğu alanları, bir izin listesiyle seçerek döndürün; kullanıcı kaydının tamamını asla döndürmeyin. |
| `remediation.T-REM-2.principle` | Keep the answers to security questions on the server. Build the public configuration from an allow-list of keys, so that a new key stays private until somebody releases it. | Güvenlik sorularının cevaplarını sunucuda tutun. Herkese açık yapılandırmayı bir izin listesiyle oluşturun; böylece yeni bir anahtar, biri onu açana kadar gizli kalır. |
| `remediation.T-REM-3.principle` | Tell browsers and proxies not to store responses with sensitive data. | Tarayıcılara ve ara sunuculara, hassas veri içeren yanıtları saklamamalarını söyleyin. |
| `remediation.T-REM-3.example` | `res.set('Cache-Control', 'no-store')` | `res.set('Cache-Control', 'no-store')` |
| `remediation.T-REM-4.principle` | Send no CORS header if no other site needs the API. Otherwise allow only known origins from a fixed list; never `*`, `null` or the origin of the request without a check. | API'ye başka bir sitenin ihtiyacı yoksa CORS başlığı göndermeyin. Varsa yalnızca sabit bir listedeki bilinen origin'lere izin verin; asla `*`, `null` veya isteğin origin'ini kontrol etmeden kullanmayın. |
| `remediation.T-REM-4.example` | `app.use(cors({ origin: ['https://shop.example'] }))` | `app.use(cors({ origin: ['https://shop.example'] }))` |
| `remediation.T-REM-5.principle` | Write error details only to the server log and send users a general message. Do not use development error pages in production. Answer unknown paths with 404 and denied access with 403. | Hata ayrıntılarını yalnızca sunucu günlüğüne yazın, kullanıcılara genel bir mesaj gönderin. Canlı ortamda geliştirme hata sayfaları kullanmayın. Bilinmeyen yollara 404, reddedilen erişime 403 ile yanıt verin. |
| `remediation.T-REM-5.example` | replace the `errorhandler` package, which is meant for development, with your own handler: | geliştirme için tasarlanmış `errorhandler` paketi yerine kendi hata işleyicinizi kullanın: |
| `remediation.T-REM-6.principle` | Error pages must not contain the name and version of the framework. | Hata sayfaları framework'ün adını ve sürümünü içermemelidir. |
| `remediation.T-REM-6.example` | the error handler of T-REM-5 solves this too. | T-REM-5'teki hata işleyicisi bunu da çözer. |
| `remediation.T-REM-7.principle` | Show the version of the application only to administrators, if users do not need it. | Kullanıcıların ihtiyacı yoksa uygulamanın sürümünü yalnızca yöneticilere gösterin. |
| `remediation.T-REM-7.example` | `app.get('/rest/admin/application-version', requireAdmin, showVersion)` | `app.get('/rest/admin/application-version', requireAdmin, showVersion)` |
| `remediation.T-REM-8.principle` | Never send the answer to the client. Keep it on the server with the ID of the challenge, accept it only once and let it expire. | Cevabı istemciye asla göndermeyin. Cevabı captcha kimliğiyle birlikte sunucuda tutun, yalnızca bir kez kabul edin ve süresi dolsun. |
| `remediation.T-REM-9.principle` | Allow scripts and other content only from known sources. Start in report-only mode, correct the reported places, then enforce the policy. | Betiklere ve diğer içeriğe yalnızca bilinen kaynaklardan izin verin. Report-only modunda başlayın, bildirilen yerleri düzeltin, sonra politikayı zorunlu yapın. |
| `remediation.T-REM-9.note` | Angular applications may use inline styles. If a policy has no `style-src`, browsers fall back to `default-src`; with `'self'` they then block inline styles. Look especially for style violations while testing with `reportOnly`. helmet 5 and later adds its own defaults to this example, including a `style-src` that allows inline styles. With `useDefaults: false`, an older helmet or another technology, the fallback applies. (This behaviour of helmet was not tested.) | Angular uygulamaları satır içi stiller kullanabilir. Bir politikada `style-src` yoksa tarayıcılar `default-src` değerini kullanır; `'self'` ile satır içi stiller engellenir. `reportOnly` ile denerken özellikle stil ihlallerine bakın. helmet 5 ve sonrası bu örneğe kendi varsayılanlarını ekler; bunların arasında satır içi stillere izin veren bir `style-src` de vardır. `useDefaults: false`, daha eski bir helmet veya başka bir teknoloji kullanılıyorsa `default-src` geçerli olur. (helmet'in bu davranışı test edilmedi.) |
| `remediation.T-REM-10.principle` | Send other sites at most the origin, never the full address. | Başka sitelere en fazla origin'i gönderin, adresin tamamını asla göndermeyin. |
| `remediation.T-REM-10.example` | `app.use(helmet.referrerPolicy({ policy: 'strict-origin-when-cross-origin' }))` | `app.use(helmet.referrerPolicy({ policy: 'strict-origin-when-cross-origin' }))` |
| `remediation.T-REM-11.principle` | Forbid browsers to guess content types (`nosniff`), allow framing only by the own site, and switch off browser features that the application does not use. | Tarayıcıların içerik türünü tahmin etmesini yasaklayın (`nosniff`), çerçeve içinde göstermeye yalnızca kendi siteniz için izin verin ve uygulamanın kullanmadığı tarayıcı özelliklerini kapatın. |
| `remediation.T-REM-11.example` | `app.use(helmet())` sets `nosniff` and `X-Frame-Options: SAMEORIGIN`. It does not set `Permissions-Policy`: | `app.use(helmet())`, `nosniff` ve `X-Frame-Options: SAMEORIGIN` değerlerini ayarlar. `Permissions-Policy` başlığını ayarlamaz: |
| `remediation.T-REM-11.warning` | helmet() also enables a default Content-Security-Policy that may break the application; configure it together with T-REM-9. | helmet() varsayılan bir Content-Security-Policy de açar ve bu uygulamayı bozabilir; T-REM-9 ile birlikte yapılandırın. |
| `remediation.T-REM-12.principle` | Allow inline scripts only with a nonce or hash instead of `'unsafe-inline'`. Remove `'unsafe-eval'` and broad sources such as `*`, `https:` and `data:`. Set `object-src 'none'` and `base-uri 'self'`. | Satır içi betiklere `'unsafe-inline'` yerine yalnızca nonce veya hash ile izin verin. `'unsafe-eval'` ile `*`, `https:` ve `data:` gibi geniş kaynakları kaldırın. `object-src 'none'` ve `base-uri 'self'` ayarlayın. |
| `remediation.T-REM-12.example` | set these directives in the policy of T-REM-9. | bu yönergeleri T-REM-9'daki politikada ayarlayın. |
| `remediation.T-REM-13.principle` | Set `HttpOnly`, `Secure` and `SameSite`, and leave out `Domain`. `Secure` needs HTTPS. | `HttpOnly`, `Secure` ve `SameSite` ayarlayın, `Domain` kullanmayın. `Secure` HTTPS gerektirir. |
| `remediation.T-REM-13.example` | `res.cookie('sid', id, { httpOnly: true, secure: true, sameSite: 'lax' })` | `res.cookie('sid', id, { httpOnly: true, secure: true, sameSite: 'lax' })` |
| `remediation.T-REM-14.principle` | Do not name the server software in headers. Do not deploy source maps, or allow them only for developers. | Başlıklarda sunucu yazılımının adını yazmayın. Source map dosyalarını yayınlamayın veya yalnızca geliştiricilere açın. |
| `remediation.T-REM-14.example` | `app.disable('x-powered-by')`, and leave `.map` files out of the deployed folder. | `app.disable('x-powered-by')` kullanın ve `.map` dosyalarını yayınlanan klasöre koymayın. |
| `remediation.T-REM-15.principle` ⏳ | Disable directory listing and move files that must not be public out of the web root. | Dizin listelemeyi kapatın ve herkese açık olmaması gereken dosyaları web kök dizininin dışına taşıyın. |
| `remediation.T-REM-15.example_general` ⏳ | Do not use `serve-index` in Express; nginx `autoindex off`; Apache `Options -Indexes`. | Express'te `serve-index` kullanmayın; nginx'te `autoindex off`; Apache'de `Options -Indexes`. |
| `remediation.T-REM-16.principle` ⏳ | Store passwords with a slow, salted algorithm; MD5 and SHA-1 are not suitable for passwords. | Parolaları yavaş ve tuzlanmış bir algoritmayla saklayın; MD5 ve SHA-1 parolalar için uygun değildir. |
| `remediation.T-REM-16.example_general` ⏳ | bcrypt, scrypt or Argon2. | bcrypt, scrypt ya da Argon2. |
| `remediation.T-REM-17.principle` ⏳ | Keep the list of allowed redirect destinations short and review it regularly; remove destinations that are no longer needed, or link to external sites directly instead of through the redirect. | İzin verilen yönlendirme hedeflerinin listesini kısa tutun ve düzenli olarak gözden geçirin; artık gerekmeyen hedefleri kaldırın ya da dış sitelere yönlendirme yerine doğrudan bağlantı verin. |
| `remediation.T-REM-17.example_general` ⏳ | Keep the allowlist in one reviewed configuration file, and compare the full destination exactly, not with a prefix or substring match. | İzin listesini gözden geçirilen tek bir yapılandırma dosyasında tutun ve hedefin tamamını birebir karşılaştırın; önek ya da alt dize eşleşmesi kullanmayın. |
| `remediation.T-REM-17.limit` ⏳ | GhostMap did not test whether the allowlist can be bypassed; that would require inventing values. | GhostMap izin listesinin atlatılıp atlatılamayacağını denemedi; bunun için değer uydurmak gerekirdi. |

## Etki gerekçeleri (T-IMP)

| Anahtar | English | Türkçe |
|---|---|---|
| `impact.T-IMP-1` | Anyone can read the data. | Veriyi herkes okuyabilir. |
| `impact.T-IMP-2` | No data is exposed now, but the interface is built to return it. | Şu an açığa çıkan veri yok, ama arayüz bu veriyi döndürecek şekilde yapılmış. |
| `impact.T-IMP-3` | Anyone without a session can trigger it with an unknown `/rest` or `/api` path, and it shows the internal structure (file paths, framework). | Oturum açmamış herkes bunu bilinmeyen bir `/rest` veya `/api` yoluyla tetikleyebilir ve iç yapı (dosya yolları, framework) görünür. |
| `impact.T-IMP-4` | A script can read the answer from the same response. | Bir betik cevabı aynı yanıttan okuyabilir. |
| `impact.T-IMP-5` | The main application page has no additional layer against XSS. | Ana uygulama sayfasında XSS'e karşı ek bir savunma katmanı yok. |
| `impact.T-IMP-6` | Error pages are not where users work. | Kullanıcılar hata sayfalarında çalışmaz. |
| `impact.T-IMP-7` | Helps an attacker to choose, but is no weakness by itself. | Saldırganın seçim yapmasına yardım eder, ama tek başına bir zayıflık değildir. |
| `impact.T-IMP-9` | The default of current browsers is safe. | Güncel tarayıcıların varsayılanı güvenlidir. |
| `impact.T-IMP-10` | Browsers do not send cookies to such endpoints cross-origin. | Tarayıcılar böyle uç noktalara başka bir origin'den çerez göndermez. |
| `impact.T-IMP-11` | Needs another condition to do harm. | Zarar vermesi için başka bir koşul daha gerekir. |
| `impact.T-IMP-12` | Any website can read the data through the browser of a visitor, and the data can stay in a cache. CORS `*` matters most where only the visitor can reach the server (local network, localhost); otherwise an attacker can read the data directly. | Herhangi bir site, ziyaretçinin tarayıcısı üzerinden veriyi okuyabilir ve veri önbellekte kalabilir. CORS `*` en çok, sunucuya yalnızca ziyaretçinin erişebildiği yerde (yerel ağ, localhost) önemlidir; aksi halde saldırgan veriyi doğrudan okuyabilir. |
| `impact.T-IMP-13` | Only matters together with content that a browser could misread. | Yalnızca tarayıcının yanlış yorumlayabileceği bir içerikle birlikte önemlidir. |
| `impact.T-IMP-14` | The page users work on can be shown inside another site (clickjacking). | Kullanıcıların çalıştığı sayfa başka bir sitenin içinde gösterilebilir (clickjacking). |
| `impact.T-IMP-15` | Less to click on there. | Orada tıklanacak daha az şey vardır. |
| `impact.T-IMP-16` | An additional restriction, not a protection by itself. | Ek bir kısıtlamadır, tek başına bir koruma değildir. |
| `impact.T-IMP-17` | The policy does not stop injected scripts, as if there were none (T-IMP-5). | Politika, araya sokulan betikleri durdurmaz; sanki hiç politika yokmuş gibi (T-IMP-5). |
| `impact.T-IMP-19` | A gap in an existing policy. | Var olan bir politikadaki boşluk. |
| `impact.T-IMP-20` | An injected script could read the session. | Araya sokulan bir betik oturumu okuyabilir. |
| `impact.T-IMP-21` | Some browsers, such as Chrome, use `Lax` by default; others do not. | Chrome gibi bazı tarayıcılar varsayılan olarak `Lax` kullanır, bazıları kullanmaz. |
| `impact.T-IMP-22` | Subdomains receive the cookie too. | Çerez alt alan adlarına da gönderilir. |
| `impact.T-IMP-23` | The target is served over HTTP. | Hedef HTTP üzerinden sunuluyor. |
| `impact.T-IMP-25` | Shows the original source code. | Özgün kaynak kodu gösterir. |
| `impact.T-IMP-26` | Another site can read data of the logged-in user. | Başka bir site, oturum açmış kullanıcının verisini okuyabilir. |
| `impact.T-IMP-27` | Browsers reject it; reported as a wrong configuration. | Tarayıcılar bunu reddeder; yanlış yapılandırma olarak raporlanır. |
| `impact.T-IMP-28` | There is no problem to weigh. | Değerlendirilecek bir sorun yok. |
| `impact.T-IMP-30` | Scripts can read it, but the name does not suggest a session. | Betikler okuyabilir, ama adı bir oturum çerezine benzemiyor. |
| `impact.T-IMP-31` | Set on purpose, so the default of browsers does not protect; the session is sent with cross-site requests. | Bilerek ayarlanmış, bu yüzden tarayıcı varsayılanı korumaz; oturum siteler arası isteklerle gönderilir. |
| `impact.T-IMP-32` | As T-IMP-31, but without a session. | T-IMP-31 gibi, ama oturum çerezi değil. |
| `impact.T-IMP-33` | Sandboxed pages can read the response, but no cookies are sent. | Sandbox içindeki sayfalar yanıtı okuyabilir, ama çerez gönderilmez. |
| `impact.T-IMP-34` | Browsers reject the answer; reported as a wrong configuration. | Tarayıcılar yanıtı reddeder; yanlış yapılandırma olarak raporlanır. |
| `impact.T-IMP-35` | The same effect as `*` (T-IMP-17). | `*` ile aynı etki (T-IMP-17). |
| `impact.T-IMP-37` | The header switches the safe default off: full addresses go to other sites. | Başlık güvenli varsayılanı kapatır: adresin tamamı diğer sitelere gider. |
| `impact.T-IMP-38` | As T-IMP-24, with less detail. | T-IMP-24 gibi, ama daha az ayrıntı verir. |
| `impact.T-IMP-39` | Not the main application page (T-IMP-5). | Ana uygulama sayfası değil (T-IMP-5). |
| `impact.T-IMP-41` | A report-only policy is present but not enforced. | Report-only bir politika var ama uygulanmıyor. |
| `impact.T-IMP-42` ⏳ | The content of a folder is listed publicly; this makes it easy to find files that should be hidden. | Bir klasörün içeriği herkese açık listeleniyor; bu, gizli kalması gereken dosyaların bulunmasını kolaylaştırır. |
| `impact.T-IMP-43` ⏳ | What is at risk can be seen concretely. | Risk altındaki şey somut olarak görülüyor. |
| `impact.T-IMP-44` ⏳ | After a leak the passwords can be cracked easily. | Bir sızıntıda parolalar kolayca kırılabilir. |
| `impact.T-IMP-45` ⏳ | Every accepted destination is a place the application sends users to under its own name; whether each is still needed is a human judgement. | Kabul edilen her hedef, uygulamanın kullanıcıları kendi adıyla gönderdiği bir yerdir; her birine hâlâ gerek olup olmadığı bir insan yargısıdır. |

## Güven gerekçeleri (T-CONF)

| Anahtar | English | Türkçe |
|---|---|---|
| `confidence.no_data` | There is no data to decide. | Karar vermek için veri yok. |
| `confidence.same_result` | Same status code and same result of the check in {count} of {count} requests. | Durum kodu ve kontrolün sonucu {count} isteğin hepsinde aynı. |
| `confidence.identical_canaries` | The canary requests returned the identical page. | Kanarya istekleri birebir aynı sayfayı döndürdü. |
| `confidence.body_varies` | The body varies, the checked property does not. | Yanıtın gövdesi değişiyor, kontrol edilen özellik değişmiyor. |
| `confidence.status_differs` | The status code differs between the requests. | Durum kodu istekler arasında değişiyor. |
| `confidence.depends_on_missing_fields` | Not all fields were recorded, and the result depends on them. | Alanların hepsi kaydedilmedi ve sonuç eksik alanlara bağlı. |
| `confidence.inference` | The observation rests on an inference. | Gözlem bir çıkarıma dayanıyor. |
| `confidence.one_request` | There is only one answered request. | Yanıtlanan yalnızca bir istek var. |
| `confidence.result_differs` | The result of the check differs between the requests. | Kontrolün sonucu istekler arasında değişiyor. |
| `confidence.seen_stays_observed` | Not all fields were recorded, but a problem that was seen stays observed. | Alanların hepsi kaydedilmedi, ama görülmüş bir sorun görülmüş olarak kalır. |
| `confidence.baseline_drift` | Baseline drift: measurement conditions changed during the run. | Baseline drift: ölçüm koşulları çalıştırma sırasında değişti. |
| `confidence.baseline_unchecked` | Baseline could not be checked at the end of the run. | Çalıştırmanın sonunda baseline kontrol edilemedi. |
| `confidence.shape_only` ⏳ | Only the shape of the values was seen; a value that looks like a hash may also be a random ID. | Yalnızca değerlerin biçimi görüldü; özete benzeyen bir değer rastgele bir kimlik de olabilir. |

## Diğer gerekçeler

| Anahtar | English | Türkçe |
|---|---|---|
| `rationale.sensitive_exposed` ⏳ | Readable without a session. Filled fields: {fields}. | Oturum açmadan okunabiliyor. Dolu alanlar: {fields}. |
| `rationale.combination` | Two factors increase the impact: CORS `*` and no `no-store`. | Etkiyi artıran iki etken var: CORS `*` ve `no-store` eksikliği. |
| `rationale.no_sensitive_fields` | The response has no field with a sensitive name. | Yanıtta hassas adlı bir alan yok. |
| `status.shown_directly` | The evidence shows the problem directly, with high confidence. | Kanıt sorunu doğrudan gösteriyor ve güven yüksek. |
| `status.only_medium` | The confidence is only medium. | Güven yalnızca orta düzeyde. |
| `status.only_low` | The confidence is only low. | Güven düşük düzeyde. |
| `status.disproved` | Status 200 looked like a hit, but it is the server's default response. | Durum kodu 200 bir bulgu gibi görünüyordu, ama bu sunucunun varsayılan yanıtı. |
| `status.from_check` | Taken from the check as it is. | Kontrolden olduğu gibi alındı. |
| `norule.no_impact_rule` | No impact rule. | Etki kuralı yok. |
| `norule.existence_unclear` | Existence is claimed, but the response was not told apart from the default one. | Varlık iddia ediliyor, ama yanıt varsayılan yanıttan ayırt edilemedi. |
| `norule.no_finding` | There is no finding it could contribute to. | Katkıda bulunabileceği bir bulgu yok. |
| `contribution.denied_with_500` | Access is denied with status 500 ("Blocked illegal activity"). | Erişim, durum kodu 500 ile reddediliyor ("Blocked illegal activity"). |
| `status.contents_not_requested` ⏳ | File contents were deliberately not requested (D29). | Dosya içerikleri bilerek istenmedi (D29). |
| `status.assumed_password_hash` ⏳ | That the values are password hashes is an assumption. | Değerlerin parola özeti olması bir varsayım. |
| `rationale.password_looks_hashed.md5` ⏳ | The password field looks like an MD5-like hash; that it really is a hash was not verified (see: Weak password hashing). | Parola alanı MD5 benzeri bir özete benziyor; gerçekten bir özet olduğu doğrulanmadı (bkz. Zayıf parola özeti). |
| `rationale.password_looks_hashed.sha1` ⏳ | The password field looks like a SHA-1-like hash; that it really is a hash was not verified (see: Weak password hashing). | Parola alanı SHA-1 benzeri bir özete benziyor; gerçekten bir özet olduğu doğrulanmadı (bkz. Zayıf parola özeti). |
| `status.destination_needs_review` ⏳ | Whether a destination is still needed is a human judgement; GhostMap cannot know it. | Bir hedefin hâlâ gerekip gerekmediği bir insan yargısıdır; GhostMap bunu bilemez. |

## Doğruluk ölçümü

| Anahtar | English | Türkçe |
|---|---|---|
| `ui.accuracy.heading` ⏳ | How accurate is GhostMap? | GhostMap ne kadar isabetli? |
| `ui.accuracy.label.development` ⏳ | Development measurement: the results of this run were known before the reference list was frozen. The main numbers come from the official run. | Geliştirme ölçümü: bu çalıştırmanın sonuçları, referans liste dondurulmadan önce biliniyordu. Asıl sayılar resmî çalıştırmadan gelir. |
| `ui.accuracy.label.official` ⏳ | Official measurement: the reference list was frozen before this run. | Resmî ölçüm: referans liste bu çalıştırmadan önce donduruldu. |
| `ui.accuracy.intro` ⏳ | The reference list names every challenge of Juice Shop {version} ({total}) and says whether passive observation can show it. Challenges that are disabled in this installation are not counted. | Referans liste, Juice Shop {version} sürümündeki her challenge'ı ({total}) adıyla sayar ve pasif gözlemin onu gösterip gösteremeyeceğini belirtir. Bu kurulumda kapalı olan challenge'lar sayılmaz. |
| `ui.accuracy.result.found` ⏳ | Found | Bulundu |
| `ui.accuracy.result.found_in_inventory` ⏳ | Only in the attack surface | Yalnızca saldırı yüzeyinde |
| `ui.accuracy.result.found_first_step` ⏳ | First step shown | İlk adım gösterildi |
| `ui.accuracy.result.missed` ⏳ | Missed, although in scope | Kapsam içinde ama kaçırıldı |
| `ui.accuracy.result.out_of_scope` ⏳ | Out of scope by design | Tasarım gereği kapsam dışı |
| `ui.accuracy.result.not_counted` ⏳ | Disabled here, not counted | Burada kapalı, sayılmaz |
| `ui.accuracy.in_scope_heading` ⏳ | Challenges in scope | Kapsam içindeki challenge'lar |
| `ui.accuracy.first_step_heading` ⏳ | Out of scope, with a first step that can be observed | Kapsam dışı, ilk adımı gözlemlenebilen |
| `ui.accuracy.out_heading` ⏳ | Out of scope, by reason | Kapsam dışı, nedene göre |
| `ui.accuracy.out_intro` ⏳ | A challenge can have several reasons. By design, GhostMap adds no module for these. | Bir challenge'ın birden çok nedeni olabilir. GhostMap tasarım gereği bunlar için modül eklemez. |
| `ui.accuracy.challenge` ⏳ | Challenge | Challenge |
| `ui.accuracy.why` ⏳ | Why | Neden |
| `ui.accuracy.not_on_list_heading` ⏳ | Findings that answer no challenge | Hiçbir challenge'a karşılık gelmeyen bulgular |
| `ui.accuracy.not_on_list_intro` ⏳ | A person judges each one: a real weakness, or a false alarm. | Her birini bir insan değerlendirir: gerçek bir zayıflık mı, yanlış alarm mı. |
| `ui.accuracy.verdict` ⏳ | Verdict | Karar |
| `ui.accuracy.verdict.real` ⏳ | Real weakness | Gerçek zayıflık |
| `ui.accuracy.verdict.false_alarm` ⏳ | False alarm | Yanlış alarm |
| `ui.accuracy.verdict.pending` ⏳ | Verdict pending | Karar bekleniyor |
| `ui.accuracy.none` ⏳ | None. | Yok. |
| `ui.accuracy.first_step.shown` ⏳ | First step shown. | İlk adım gösterildi. |
| `ui.accuracy.first_step.not_shown` ⏳ | First step not shown. | İlk adım gösterilmedi. |
| `ui.accuracy.reference` ⏳ | Reference list: SHA-256 {sha}. Method: docs/accuracy.md. | Referans liste: SHA-256 {sha}. Yöntem: docs/accuracy.md. |
| `ui.accuracy.reason.needs_session` ⏳ | needs a logged-in session | oturum açılmış olmasını gerektirir |
| `ui.accuracy.reason.needs_write_method` ⏳ | needs requests that change data (for example POST) | veri değiştiren istekler gerektirir (örneğin POST) |
| `ui.accuracy.reason.needs_payload` ⏳ | needs a crafted input (payload) | özel hazırlanmış bir girdi (payload) gerektirir |
| `ui.accuracy.reason.needs_active_attack` ⏳ | needs an active attack (guessing, flooding, timing) | aktif bir saldırı gerektirir (tahmin, yük bindirme, zamanlama) |
| `ui.accuracy.reason.needs_guessed_value` ⏳ | needs a path or value that is not in the code | kodda olmayan bir yol ya da değer gerektirir |
| `ui.accuracy.reason.needs_other_tool` ⏳ | needs another tool (wallet, browser, another website) | başka bir araç gerektirir (cüzdan, tarayıcı, başka bir site) |
| `ui.accuracy.reason.needs_human_analysis` ⏳ | needs human analysis (decoding, images, reading) | insan yorumu gerektirir (çözme, görsel inceleme, okuma) |
| `ui.accuracy.reason.needs_outside_source` ⏳ | needs information from outside the application (OSINT) | uygulama dışından bilgi gerektirir (OSINT) |
| `ui.accuracy.reason.disabled_here` ⏳ | disabled in this installation | bu kurulumda kapalı |
| `ui.accuracy.miss.not_extracted` ⏳ | {path} was not found in the JavaScript. | {path} JavaScript içinde bulunamadı. |
| `ui.accuracy.miss.unextractable.one` ⏳ | {count} route was recorded as not extractable. | {count} yol, çıkarılamadı olarak kaydedildi. |
| `ui.accuracy.miss.unextractable.other` ⏳ | {count} routes were recorded as not extractable. | {count} yol, çıkarılamadı olarak kaydedildi. |
| `ui.accuracy.miss.not_in_standard_paths` ⏳ | {path} is a standard path, and GhostMap has no list of standard paths yet. | {path} standart bir yol, ve GhostMap'te henüz standart yollar listesi yok. |
| `ui.accuracy.miss.own_policy` ⏳ | {path} was found but deliberately not requested: only one redirect variant is requested (D11). | {path} bulundu ama bilerek istenmedi: yalnızca bir yönlendirme varyantı istenir (D11). |
| `ui.accuracy.miss.not_probed` ⏳ | {path} was found but not requested ({reasons}). | {path} bulundu ama istenmedi ({reasons}). |
| `ui.accuracy.miss.not_answered` ⏳ | {path} was requested, but not answered with success. | {path} istendi ama başarılı bir yanıt gelmedi. |
| `ui.accuracy.miss.default_answer` ⏳ | {path} returned only the default answer. | {path} yalnızca varsayılan yanıtı döndürdü. |
| `ui.accuracy.miss.judged_inconclusive` ⏳ | {path} was requested, but the result could not be judged. | {path} istendi ama sonuç değerlendirilemedi. |
| `ui.accuracy.miss.no_check` ⏳ | There is no check {check} yet. | Henüz şu kontrol yok: {check}. |
| `ui.accuracy.miss.check_found_nothing` ⏳ | The check {check} found nothing. | Şu kontrol bir şey bulmadı: {check}. |
| `ui.accuracy.miss.not_implemented` ⏳ | Observations in the JavaScript code (D20, rule {rule}) are not implemented yet. | JavaScript kodundaki gözlemler (D20, kural {rule}) henüz yok. |
| `ui.accuracy.miss.other_category` ⏳ | {path} was found, but not as a client route. | {path} bulundu, ama istemci yolu olarak değil. |
| `ui.accuracy.naive.heading` ⏳ | Compared with two simulated naive scanners | İki benzetilmiş naif tarayıcıyla karşılaştırma |
| `ui.accuracy.naive.intro` ⏳ | Both are simulations on the same stored responses, not real tools, and no request was sent for them. They use GhostMap's checks but not its judging. | İkisi de aynı kayıtlı yanıtlar üzerinde yapılmış benzetimdir, gerçek araçlar değildir; onlar için hiçbir istek gönderilmedi. GhostMap'in kontrollerini kullanırlar, ama değerlendirmesini kullanmazlar. |
| `ui.accuracy.naive.naive_judging` ⏳ | Simulated naive scanner (a): no trust layer and no canary requests. Every 200 answer is reported as "exists", and every problem a check found is reported once for each path. | Benzetilmiş naif tarayıcı (a): güven katmanı ve kanarya isteği yok. Her 200 yanıtı "var" diye raporlanır; bir kontrolün bulduğu her sorun her yol için ayrı raporlanır. |
| `ui.accuracy.naive.naive_context` ⏳ | Simulated naive scanner (b): as (a), and every result that GhostMap's checks call "not applicable" is reported as a problem too, for example HSTS over HTTP. | Benzetilmiş naif tarayıcı (b): (a) gibi; ayrıca GhostMap'in kontrollerinin "geçerli değil" dediği her sonuç da sorun olarak raporlanır, örneğin HTTP üzerinde HSTS. |
| `ui.accuracy.naive.ghostmap` ⏳ | GhostMap (findings and potential findings) | GhostMap (bulgular ve olası bulgular) |
| `ui.accuracy.naive.reported` ⏳ | Reported | Raporlanan |
| `ui.accuracy.naive.duplicates` ⏳ | Same cause on another path | Aynı neden, başka yol |
| `ui.accuracy.naive.false_alarms` ⏳ | False alarms | Yanlış alarmlar |
| `ui.accuracy.naive.pending` ⏳ | {count} candidates, review pending | {count} aday, inceleme bekliyor |
| `ui.accuracy.naive.details` ⏳ | Details, with every candidate and its evidence ID: {path} | Ayrıntılar, her aday ve kanıt kimliğiyle: {path} |
| `ui.accuracy.naive.reason.same_bytes_as_home_page` ⏳ | The answer has the same bytes as the home page: the application answers unknown paths with it. | Yanıt ana sayfayla aynı baytlara sahip: uygulama bilinmeyen yollara bu sayfayla yanıt veriyor. |
| `ui.accuracy.naive.reason.not_applicable_here` ⏳ | Not applicable in this context: GhostMap's check {check} does not apply to this answer. | Bu bağlamda geçerli değil: GhostMap'in {check} kontrolü bu yanıt için geçerli değil. |
| `ui.accuracy.naive.conservative` ⏳ | Real header scanners may also report missing CSP or frame protection on JSON responses; this simulation does not count such rows, so its false-alarm numbers are deliberately conservative. | Gerçek başlık tarayıcıları JSON yanıtlarda da CSP veya çerçeve korumasının eksik olduğunu raporlayabilir; bu benzetim bu tür satırları saymaz, bu yüzden yanlış alarm sayıları bilerek temkinlidir. |
| `ui.accuracy.naive.ghostmap_real` ⏳ | {real} of {total} findings are real weaknesses ({off_list} not on the list, {matched} matched challenges) | gerçek zayıflık: {total} bulgudan {real} (listede olmayan {off_list}, challenge'larla eşleşen {matched}) |
| `ui.accuracy.naive.verdicts_pending` ⏳ | not known yet: verdicts are pending (see above) | henüz bilinmiyor: kararlar bekleniyor (yukarıya bakın) |
| `ui.accuracy.shared_first_step.directory_listing` ⏳ | {count} of these first steps come from one observation: the {path} directory listing. | Bu ilk adımlardan {count} tanesi tek bir gözlemden geliyor: {path} dizin listesi. |
| `ui.accuracy.shared_first_step.generic` ⏳ | {count} of these first steps come from one observation: {check} on {path}. | Bu ilk adımlardan {count} tanesi tek bir gözlemden geliyor: {path} üzerindeki {check} sonucu. |
| `ui.accuracy.rule_changes_heading` ⏳ | Rule changes after a development measurement | Bir geliştirme ölçümünden sonra değişen kurallar |
| `ui.accuracy.rule_change.d11` ⏳ | D11, redirect variants: This rule was changed after the development measurement showed Outdated Allowlist as missed (own_policy); the reference list was not changed. | D11, yönlendirme biçimleri: Bu kural, geliştirme ölçümü Outdated Allowlist'i kaçırılmış (own_policy) gösterdikten sonra değiştirildi; referans listesi değiştirilmedi. |
| `ui.accuracy.result.found_potential_confirmed` ⏳ | found (as potential; confirmed by a human verdict) | bulundu (potential olarak; bir insan hükmüyle doğrulandı) |
| `ui.accuracy.result.found_potential_unconfirmed` ⏳ | found (as potential; no human verdict yet) | bulundu (potential olarak; henüz insan hükmü yok) |
| `ui.accuracy.note.outdated_allowlist_potential` ⏳ | Outdated Allowlist is counted as found in the inventory, because the frozen reference ties it to a request. GhostMap also raised a potential finding for the redirect allowlist, confirmed by a human verdict; it is not counted as found, so the numbers stay tied to the frozen reference. | Outdated Allowlist envanterde bulundu olarak sayılıyor, çünkü dondurulmuş referans bu görevi bir isteğe bağlıyor. GhostMap redirect allowlist için bir potential bulgu da çıkardı ve bu bulgu bir insan hükmüyle doğrulandı; yine de bulundu sayılmıyor, böylece sayılar dondurulmuş referansa bağlı kalıyor. |
| `ui.accuracy.runtime_routes.one` ⏳ | Routes that the application builds at runtime with arithmetic are not resolved, because GhostMap never runs the target's code. {count} in-scope challenge ({names}) is missed for this reason. | Uygulamanın çalışma anında aritmetikle kurduğu route'lar çözülmez, çünkü GhostMap hedefin kodunu hiç çalıştırmaz. Kapsamdaki {count} görev ({names}) bu yüzden kaçırıldı. |
| `ui.accuracy.runtime_routes.other` ⏳ | Routes that the application builds at runtime with arithmetic are not resolved, because GhostMap never runs the target's code. {count} in-scope challenges ({names}) are missed for this reason. | Uygulamanın çalışma anında aritmetikle kurduğu route'lar çözülmez, çünkü GhostMap hedefin kodunu hiç çalıştırmaz. Kapsamdaki {count} görev ({names}) bu yüzden kaçırıldı. |

## Arayüz

| Anahtar | English | Türkçe |
|---|---|---|
| `ui.report_name` | Security assessment report | Güvenlik değerlendirme raporu |
| `ui.language_nav` | Language | Dil |
| `ui.target` | Target | Hedef |
| `ui.kind.trial` | Trial run | Deneme çalıştırması |
| `ui.kind.official` | Official run | Resmi çalıştırma |
| `ui.headline.findings.one` | {count} finding, | {count} bulgu |
| `ui.headline.findings.other` | {count} findings, | {count} bulgu |
| `ui.headline.findings_only.one` | {count} finding | {count} bulgu |
| `ui.headline.findings_only.other` | {count} findings | {count} bulgu |
| `ui.headline.alarms.one` | and {count} false alarm we ruled out | ve elediğimiz {count} yanlış alarm |
| `ui.headline.alarms.other` | and {count} false alarms we ruled out | ve elediğimiz {count} yanlış alarm |
| `ui.summary.search.one` | GhostMap read {scripts} JavaScript files of the application and found {count} possible address in them. | GhostMap uygulamanın {scripts} JavaScript dosyasını okudu ve içlerinde {count} olası adres buldu. |
| `ui.summary.search.other` | GhostMap read {scripts} JavaScript files of the application and found {count} possible addresses in them. | GhostMap uygulamanın {scripts} JavaScript dosyasını okudu ve içlerinde {count} olası adres buldu. |
| `ui.summary.probes` | It then requested {probed} of {approved} approved addresses, without logging in and only with reading requests (GET or HEAD). | Sonra onaylı {approved} adresten {probed} tanesine, oturum açmadan ve yalnızca okuma istekleriyle (GET veya HEAD) baktı. |
| `ui.summary.rules` | Every judgement below names the rules and the evidence behind it. | Aşağıdaki her değerlendirme, dayandığı kuralları ve kanıtları gösterir. |
| `ui.summary.potential.one` | {count} more observation is not certain and is listed separately. | Kesin olmayan {count} gözlem daha var; bunlar ayrı listelenir. |
| `ui.summary.potential.other` | {count} more observations are not certain and are listed separately. | Kesin olmayan {count} gözlem daha var; bunlar ayrı listelenir. |
| `ui.warning.not_completed` | This run did not finish normally (status: {status}). Missing results do not mean that everything is fine. | Bu çalıştırma normal tamamlanmadı (durum: {status}). Eksik sonuçlar, her şeyin yolunda olduğu anlamına gelmez. |
| `ui.warning.scripts_changed` | The scripts differ from the approved ones, so no address was requested. | Betikler onaylanmış olanlardan farklı, bu yüzden hiçbir adrese istek gönderilmedi. |
| `ui.warning.baseline` | The server's default response was not confirmed at the end of the run (result: {result}). No observation is rated higher than medium confidence. | Sunucunun varsayılan yanıtı çalıştırmanın sonunda doğrulanmadı (sonuç: {result}). Hiçbir gözlemin güveni orta düzeyi aşmaz. |
| `ui.warning.without_rule` | Some results have no rule and are not rated. See the section on checks. | Bazı sonuçların kuralı yok ve değerlendirilmedi. Kontroller bölümüne bakın. |
| `ui.impact.high` | High | Yüksek |
| `ui.impact.medium` | Medium | Orta |
| `ui.impact.low` | Low | Düşük |
| `ui.false_alarms_avoided` | False alarms avoided | Önlenen yanlış alarm |
| `ui.findings.heading` | Findings | Bulgular |
| `ui.findings.none` | No confirmed finding. | Doğrulanmış bulgu yok. |
| `ui.findings.low_heading` | Low impact | Düşük etkili bulgular |
| `ui.potential.heading` | Possible problems, not confirmed | Olası sorunlar, doğrulanmadı |
| `ui.potential.intro` | These observations were made, but the evidence is not strong enough to call them findings. | Bu gözlemler yapıldı, ama kanıt onlara bulgu demek için yeterince güçlü değil. |
| `ui.paths.one` | {count} path | {count} yol |
| `ui.paths.other` | {count} paths | {count} yol |
| `ui.confidence.high` | confidence high | güven yüksek |
| `ui.confidence.medium` | confidence medium | güven orta |
| `ui.confidence.low` | confidence low | güven düşük |
| `ui.confidence.inconclusive` | confidence inconclusive | güven belirsiz |
| `ui.why` | Why this rating | Neden bu değerlendirme |
| `ui.why.confidence` | Confidence | Güven |
| `ui.why.impact` | Impact | Etki |
| `ui.why.status` | Status | Durum |
| `ui.observed` | Observed | Gözlenen |
| `ui.also` | Also part of this finding | Bu bulguya dahil olan diğer gözlemler |
| `ui.all_paths` | All paths and evidence | Bütün yollar ve kanıtlar |
| `ui.path` | Path | Yol |
| `ui.result` | Result | Sonuç |
| `ui.evidence` | Evidence | Kanıt |
| `ui.found_in` | Found in the JavaScript at | JavaScript içinde bulunduğu yer |
| `ui.canary_note` | Addresses that contain {name} were made up by GhostMap to see how the server answers unknown addresses. | İçinde {name} geçen adresleri, sunucunun bilinmeyen adreslere nasıl yanıt verdiğini görmek için GhostMap uydurdu. |
| `ui.fix` | Fix: | Çözüm: |
| `ui.fix.example` | Example (Express/Node): | Örnek (Express/Node): |
| `ui.fix.note` | Note: | Not: |
| `ui.fix.warning` | Warning: | Uyarı: |
| `ui.ghost.heading` | The ghost that wasn't there | Orada olmayan hayalet |
| `ui.ghost.claim.source_map` | The original source code can be downloaded: {path} | Özgün kaynak kod indirilebiliyor: {path} |
| `ui.ghost.claim.default_response` | This address exists: {path} | Bu adres var: {path} |
| `ui.ghost.why` | The server answered with status 200, which looks like a hit. But the answer is the same page that it sends for addresses that do not exist. A scanner that only looks at the status code would have reported this. | Sunucu 200 durum koduyla yanıt verdi; bu bir bulgu gibi görünür. Ama yanıt, var olmayan adresler için gönderilen sayfayla aynı. Yalnızca durum koduna bakan bir tarayıcı bunu raporlardı. |
| `ui.checks.heading` | All checks | Bütün kontroller |
| `ui.checks.intro` | A check can appear in more than one list, because it is judged separately for every path. | Bir kontrol birden çok listede yer alabilir, çünkü her yol için ayrı değerlendirilir. |
| `ui.checks.failed` | Failed | Başarısız |
| `ui.checks.passed` | Passed | Başarılı |
| `ui.checks.inconclusive` | Could not be judged | Değerlendirilemeyen |
| `ui.checks.not_applicable` | Do not apply | Uygulanamayan |
| `ui.checks.without_rule` | No rule | Kuralı olmayan |
| `ui.checks.none` | None. | Yok. |
| `ui.checks.check` | Check | Kontrol |
| `ui.checks.count` | Paths | Yol |
| `ui.checks.no_path` | no path | yol yok |
| `ui.surface.heading` | Attack surface found | Keşfedilen saldırı yüzeyi |
| `ui.surface.intro` | Addresses found in the JavaScript of the application. Most of them were never requested; the reason is listed. | Uygulamanın JavaScript dosyalarında bulunan adresler. Çoğuna hiç istek gönderilmedi; nedeni listede yazıyor. |
| `ui.surface.category` | Category | Kategori |
| `ui.surface.found` | Found | Bulunan |
| `ui.surface.requested` | Requested | İstek gönderilen |
| `ui.surface.total` | Total | Toplam |
| `ui.category.server_api` | Server API | Sunucu API'si |
| `ui.category.server_page` | Server pages | Sunucu sayfaları |
| `ui.category.client_route` | Pages inside the app (Angular routes) | Uygulama içi sayfalar (Angular yolları) |
| `ui.category.external_url` | Links to other sites | Başka sitelere bağlantılar |
| `ui.category.unclassified` | Not clear | Belirsiz |
| `ui.category.noise` | Noise (no real addresses) | Gürültü (gerçek adres değil) |
| `ui.surface.counts_only` | Links to other sites and noise are shown only as numbers. The complete list is in report.json. | Başka sitelere bağlantılar ve gürültü yalnızca sayı olarak gösterilir. Listenin tamamı report.json dosyasında. |
| `ui.surface.methods` | Methods in the code | Koddaki metotlar |
| `ui.surface.not_requested_because` | Requested? | İstek gönderildi mi? |
| `ui.surface.yes` | yes | evet |
| `ui.surface.reasons` | Why addresses were not requested | Adreslere neden istek gönderilmedi |
| `ui.surface.reason` | Reason | Neden |
| `ui.reason.category_not_probeable` | not a server address | sunucu adresi değil |
| `ui.reason.parametric` | needs a value that GhostMap does not guess | GhostMap'in tahmin etmediği bir değer gerekiyor |
| `ui.reason.unresolved` | address could not be completed | adres tamamlanamadı |
| `ui.reason.service_base_not_called` | only a base address, never called itself | yalnızca temel adres, doğrudan çağrılmıyor |
| `ui.reason.method_outside_policy` | the code uses only writing methods such as POST | kod yalnızca POST gibi yazan metotlar kullanıyor |
| `ui.reason.masked_query_value` | contains a masked value | maskelenmiş bir değer içeriyor |
| `ui.reason.redirect_variant_inventory_only` | another form of a redirect that was requested once | bir kez denenen yönlendirmenin başka bir biçimi |
| `ui.reason.denylisted` | on the list of addresses that are never requested | asla istek gönderilmeyecekler listesinde |
| `ui.reason.needs_review` | the name suggests an action; not approved | adı bir eylem düşündürüyor; onaylanmadı |
| `ui.reason.not_approved` | not on the approved list | onaylı listede değil |
| `ui.reason.re_approval_required` | the scripts changed after the approval | betikler onaydan sonra değişmiş |
| `ui.reason.budget_exhausted` | the request budget was used up | istek bütçesi bitti |
| `ui.reason.rate_limited` | the server asked to slow down | sunucu yavaşlanmasını istedi |
| `ui.reason.target_unavailable` | the server did not answer any more | sunucu artık yanıt vermedi |
| `ui.reason.no_baseline` | the default response of the server was not known | sunucunun varsayılan yanıtı bilinmiyordu |
| `ui.limits.heading` | Limitations | Sınırlamalar |
| `ui.limit.no_session` | GhostMap never logs in. Pages and cookies that need a session were not seen. | GhostMap hiç oturum açmaz. Oturum isteyen sayfalar ve çerezler görülmedi. |
| `ui.limit.read_only` | Only GET and HEAD requests are sent. Whether a problem can really be used for an attack was not tested. | Yalnızca GET ve HEAD istekleri gönderilir. Bir sorunun gerçekten saldırıda kullanılıp kullanılamayacağı test edilmedi. |
| `ui.limit.only_javascript` | Addresses are searched only in the JavaScript of the application. Others stay unknown. | Adresler yalnızca uygulamanın JavaScript dosyalarında aranır. Diğerleri bilinmez. |
| `ui.limit.values_not_stored` | Values of sensitive fields are not stored. The report cannot say whether they are real. | Hassas alanların değerleri saklanmaz. Rapor bunların gerçek olup olmadığını söyleyemez. |
| `ui.limit.no_origin` | No Origin header is sent. Whether the server reflects foreign origins (CORS) was not tested. | Origin başlığı gönderilmez. Sunucunun yabancı origin'leri yansıtıp yansıtmadığı (CORS) test edilmedi. |
| `ui.limit.source_map_once` | The source map address is requested only once. A real source map would therefore be listed as not confirmed. | Source map adresine yalnızca bir kez istek gönderilir. Gerçek bir source map bu yüzden doğrulanmamış olarak listelenirdi. |
| `ui.limit.stable_is_not_certain` | Two equal answers are not a proof: a page can still change later. | İki aynı yanıt kesin kanıt değildir: bir sayfa sonradan yine değişebilir. |
| `ui.limit.no_js_observations` | Risks inside the JavaScript itself, such as tokens in browser storage, are not examined yet. | JavaScript'in içindeki riskler, örneğin tarayıcıda saklanan token'lar, henüz incelenmiyor. |
| `ui.limit.parametric.one` | {count} address needs a value, such as a user ID. GhostMap does not guess values, so it was not requested. | {count} adres, kullanıcı kimliği gibi bir değer istiyor. GhostMap değer tahmin etmediği için bunlara istek gönderilmedi. |
| `ui.limit.parametric.other` | {count} addresses need a value, such as a user ID. GhostMap does not guess values, so they were not requested. | {count} adres, kullanıcı kimliği gibi bir değer istiyor. GhostMap değer tahmin etmediği için bunlara istek gönderilmedi. |
| `ui.limit.runtime_params.one` | {count} request was sent without parameters that the application adds while running, so the answer may differ. | {count} istek, uygulamanın çalışırken eklediği parametreler olmadan gönderildi; yanıtlar farklı olabilir. |
| `ui.limit.runtime_params.other` | {count} requests were sent without parameters that the application adds while running, so the answers may differ. | {count} istek, uygulamanın çalışırken eklediği parametreler olmadan gönderildi; yanıtlar farklı olabilir. |
| `ui.limit.not_extractable.one` | {count} route exists in the code, but its path could not be read. | Kodda yolu okunamayan {count} route var. |
| `ui.limit.not_extractable.other` | {count} routes exist in the code, but their paths could not be read. | Kodda yolu okunamayan {count} route var. |
| `ui.limit.scripts_skipped.one` | {count} reference to a script was not followed. | {count} betik başvurusu izlenmedi. |
| `ui.limit.scripts_skipped.other` | {count} references to scripts were not followed. | {count} betik başvurusu izlenmedi. |
| `ui.limit.no_external_head` | For this report, the evidence was not compared with a hash kept elsewhere. A completely rewritten evidence folder would not be noticed. | Bu raporda kanıt, başka yerde saklanan bir hash ile karşılaştırılmadı. Baştan yazılmış bir kanıt klasörü fark edilmez. |
| `ui.footer.checks` | Checks | Kontroller |
| `ui.footer.scope` | Scope | Kapsam |
| `ui.footer.verify` | Verify the evidence | Kanıtı doğrulayın |
| `ui.footer.check_counts` | {passed} passed, {failed} failed, {inconclusive} could not be judged, {not_applicable} do not apply. Each check is counted once per path. | {passed} başarılı, {failed} başarısız, {inconclusive} değerlendirilemeyen, {not_applicable} uygulanamayan. Her kontrol, yol başına bir kez sayılır. |
| `ui.footer.scope_text` | Only {target}. {used} of at most {budget} requests, at least {delay} seconds apart. Redirects are never followed. | Yalnızca {target}. En fazla {budget} istekten {used} tanesi kullanıldı, aralarında en az {delay} saniye var. Yönlendirmeler izlenmez. |
| `ui.footer.verify_text` | Every evidence ID (such as E-0001) is a record in a hash chain. This command finds any later change: | Her kanıt kimliği (E-0001 gibi), hash zincirindeki bir kayıttır. Bu komut sonradan yapılan her değişikliği bulur: |
| `ui.footer.versions` | GhostMap {version} · scan {started} · commit {commit} | GhostMap {version} · tarama {started} · commit {commit} |
| `ui.limit.not_tested.needs_session` ⏳ | Nothing that needs a logged-in session was tested: other users' data, admin pages and the actions of a user. | Oturum gerektiren hiçbir şey test edilmedi: başka kullanıcıların verileri, yönetim sayfaları ve bir kullanıcının işlemleri. |
| `ui.limit.not_tested.needs_write_method` ⏳ | No request that changes data was sent (POST, PUT, PATCH, DELETE): forms, registrations, uploads and orders were not tested. | Veri değiştiren hiçbir istek gönderilmedi (POST, PUT, PATCH, DELETE): formlar, kayıtlar, yüklemeler ve siparişler test edilmedi. |
| `ui.limit.not_tested.needs_payload` ⏳ | No crafted input was sent: injection (SQL, NoSQL, XSS, XXE), forged tokens and manipulated paths were not tested. | Özel hazırlanmış hiçbir girdi gönderilmedi: enjeksiyon (SQL, NoSQL, XSS, XXE), sahte token'lar ve değiştirilmiş yollar test edilmedi. |
| `ui.limit.not_tested.needs_active_attack` ⏳ | No active attack was made: no password guessing, no flooding, no timing or race attacks. | Aktif saldırı yapılmadı: parola tahmini, yük bindirme, zamanlama ya da yarış (race) saldırısı yok. |
| `ui.limit.not_tested.needs_guessed_value` ⏳ | No path or value was guessed. What is not in the application's code was not requested, so hidden files and folders may exist. | Hiçbir yol ya da değer tahmin edilmedi. Uygulamanın kodunda olmayan hiçbir şey istenmedi; bu yüzden gizli dosya ve klasörler olabilir. |
| `ui.limit.not_tested.needs_other_tool` ⏳ | Nothing that needs another tool was tested: wallets, a real browser, or a page on another website. | Başka bir araç gerektiren hiçbir şey test edilmedi: cüzdanlar, gerçek bir tarayıcı ya da başka bir sitedeki bir sayfa. |
| `ui.limit.not_tested.needs_human_analysis` ⏳ | Nothing that needs human analysis was done: decoding, looking at images, reading texts for hidden hints. | İnsan yorumu gerektiren hiçbir şey yapılmadı: şifre çözme, görselleri inceleme, metinlerde gizli ipucu arama. |
| `ui.limit.not_tested.needs_outside_source` ⏳ | No information from outside the application was used (OSINT). GhostMap does not connect to the internet. | Uygulama dışından hiçbir bilgi kullanılmadı (OSINT). GhostMap internete bağlanmaz. |
| `ui.limit.listed_files_not_requested` ⏳ | Files named in a directory listing are never requested, because downloading an exposed file would be data extraction. Their names are kept only as evidence (D29). | Dizin listesinde adı geçen dosyalar hiçbir zaman istenmez; açıkta duran bir dosyayı indirmek veri çıkarmak olurdu. Adları yalnızca kanıt olarak kaydedilir (D29). |
| `ui.field.filled` ⏳ | filled | dolu |
| `ui.field.empty` ⏳ | empty | boş |
| `ui.field.unknown` ⏳ | not known | bilinmiyor |
| `ui.field.blacked_out` ⏳ | value blacked out, never stored | değer karartıldı, hiç saklanmadı |
| `ui.field.heading` ⏳ | Sensitive fields | Hassas alanlar |
| `ui.shape.email.text` ⏳ | looks like an email address | e-posta adresine benziyor |
| `ui.shape.hex_hash_md5_like.text` ⏳ | looks like a hex hash (MD5-like) | hex özete benziyor (MD5 benzeri) |
| `ui.shape.hex_hash_sha1_like.text` ⏳ | looks like a hex hash (SHA-1-like) | hex özete benziyor (SHA-1 benzeri) |
| `ui.shape.hex_hash_sha256_like.text` ⏳ | looks like a hex hash (SHA-256-like) | hex özete benziyor (SHA-256 benzeri) |
| `ui.shape.bcrypt_like.text` ⏳ | looks like a bcrypt hash | bcrypt özetine benziyor |
| `ui.shape.jwt.text` ⏳ | looks like a JWT | JWT'ye benziyor |
| `ui.shape.uuid.text` ⏳ | looks like a UUID | UUID'ye benziyor |
| `ui.shape.url.text` ⏳ | looks like a URL | URL'ye benziyor |
| `ui.shape.number.text` ⏳ | a number | bir sayı |
| `ui.shape.other.text` ⏳ | other text | başka bir metin |
| `ui.shape.not_recorded.text` ⏳ | shape not recorded | biçim kaydedilmedi |
| `ui.shape.no_text_value.text` ⏳ | no text or number value | metin ya da sayı değeri yok |
| `ui.listing.heading` ⏳ | Listed names | Listelenen adlar |
| `ui.listing.sensitive_looking` ⏳ | looks sensitive | hassas görünüyor |
| `ui.listing.plain` ⏳ | – | – |
| `ui.listing.never_requested` ⏳ | name only; the file is never requested | yalnızca ad; dosya hiçbir zaman istenmez |
| `ui.fix.example_general` ⏳ | Example: | Örnek: |
| `ui.related` ⏳ | Related finding: | İlgili bulgu: |
| `ui.derived_from` ⏳ | derived from {path} ({place}) | türetildiği dosya: {path} ({place}) |
| `ui.unknown_path.single` ⏳ | any unknown {area} path | bilinmeyen herhangi bir {area} yolu |
| `ui.unknown_path.pair` ⏳ | any unknown {first} or {second} path | bilinmeyen herhangi bir {first} ya da {second} yolu |
| `ui.unknown_path.many` ⏳ | any unknown path below {areas} | şu alanlarda bilinmeyen herhangi bir yol: {areas} |
| `ui.canary_tag` ⏳ | canary | kanarya |
| `ui.fix.limit` ⏳ | Note: | Not: |
| `ui.source.standard` ⏳ | standard path: {document} | standart yol: {document} |
| `ui.source.robots` ⏳ | robots.txt line {line} | robots.txt, satır {line} |
| `ui.reason.robots_txt_inventory_only` ⏳ | named in robots.txt; recorded only, never requested | robots.txt'te geçiyor; yalnızca kaydedildi, hiç istenmedi |
| `ui.limit.runtime_routes` ⏳ | Routes that the application builds at runtime with arithmetic are not resolved, because GhostMap never runs the target's code. | Uygulamanın çalışma anında aritmetikle kurduğu route'lar çözülmez, çünkü GhostMap hedefin kodunu hiç çalıştırmaz. |
| `ui.run_condition.bridged_vm` ⏳ | The Kali VM was connected to the home network with a bridged adapter, for SSH access. This departs from the challenge guide's isolation advice, which says not to use a bridged network. | Kali sanal makinesi, SSH erişimi için ev ağına köprü bağdaştırıcıyla bağlıydı. Bu, challenge rehberinin köprü ağ kullanılmamasını söyleyen izolasyon önerisinden bir sapmadır. |
| `ui.run_condition.heading` ⏳ | Run conditions (recorded by a person; not part of the sealed evidence) | Çalışma koşulları (bir kişi kaydetti; mühürlü kanıtın parçası değil) |
| `ui.run_condition.no_route_before` ⏳ | Before the scan there was no default route: --official checked IPv4 and IPv6 at the start, and 1.1.1.1 was unreachable. | Taramadan önce varsayılan rota yoktu: --official başlangıçta IPv4 ve IPv6'yı denetledi, 1.1.1.1'e ulaşılamıyordu. |
| `ui.run_condition.ipv4_checked_after` ⏳ | After the scan the IPv4 table still had no default route. The IPv6 table was not checked again after the scan. | Taramadan sonra IPv4 tablosunda hâlâ varsayılan rota yoktu. IPv6 tablosu taramadan sonra ayrıca kontrol edilmedi. |
| `ui.run_condition.loopback_only` ⏳ | Juice Shop was published only on 127.0.0.1:3000. A person checked that the host machine's browser could not reach it (verified during setup on 2026-12-15 and re-checked on 2026-12-18). | Juice Shop yalnızca 127.0.0.1:3000'de yayınlandı. Host makinenin tarayıcısından erişilemediği bir kişi tarafından kontrol edildi (kurulum sırasında, 2026-12-15'te doğrulandı; 2026-12-18'de yeniden kontrol edildi). |
| `ui.run_condition.routes_back_after` ⏳ | The default routes came back through DHCP after the scan had ended. | Varsayılan rotalar tarama bittikten sonra DHCP ile geri geldi. |
| `ui.run_condition.second_start_refused` ⏳ | A second start with the same name was refused before anything was sent; evidence is never overwritten. | Aynı adla ikinci bir başlatma, hiçbir şey gönderilmeden reddedildi; kanıtın üzerine asla yazılmaz. |
| `ui.run_condition.offline_tools_after` ⏳ | verify and measure ran after the network was back; both read only local files and send nothing. | verify ve measure ağ geri geldikten sonra çalıştı; ikisi de yalnızca yerel dosya okur ve hiçbir şey göndermez. |
| `ui.run_condition.score_board_kept` | A container restart does not reset Juice Shop's score board. The official run therefore started with challenges already solved by earlier development runs (evidence: the first /rest/continue-code response matches trial-4's response after its redirect requests). Findings and accuracy results do not depend on score board state. To start from a clean state in future runs, recreate the container (docker rm, then docker run) instead of restarting it. | Container'ı yeniden başlatmak Juice Shop'un skor tablosunu sıfırlamaz. Bu yüzden resmi tarama, önceki geliştirme taramalarında çözülmüş görevlerle başladı (kanıt: ilk /rest/continue-code yanıtı, trial-4'ün redirect isteklerinden sonraki yanıtıyla aynı). Bulgular ve doğruluk sonuçları skor tablosu durumuna bağlı değil. Sonraki taramalarda temiz bir durumdan başlamak için container yeniden başlatılmamalı, yeniden oluşturulmalı (önce docker rm, sonra docker run). |

## Kontrol sonuçları

| Anahtar | English | Türkçe |
|---|---|---|
| `check.headers.no_response` | No suitable response was received. | Uygun bir yanıt alınmadı. |
| `check.headers.hsts_over_http` | Browsers ignore HSTS over HTTP. | Tarayıcılar HTTP üzerinden HSTS başlığını dikkate almaz. |
| `check.headers.nosniff_set` | `X-Content-Type-Options` is `nosniff`. | `X-Content-Type-Options` değeri `nosniff`. |
| `check.headers.nosniff_invalid` | `X-Content-Type-Options` has no valid value. | `X-Content-Type-Options` geçerli bir değer içermiyor. |
| `check.headers.nosniff_missing` | `X-Content-Type-Options` is missing. | `X-Content-Type-Options` yok. |
| `check.headers.frame_ancestors_broad` | `frame-ancestors` allows any site. | `frame-ancestors` her siteye izin veriyor. |
| `check.headers.frame_ancestors_set` | Framing is restricted by `frame-ancestors`. | Çerçeve içinde gösterme `frame-ancestors` ile kısıtlı. |
| `check.headers.x_frame_options_set` | Framing is restricted by `X-Frame-Options`. | Çerçeve içinde gösterme `X-Frame-Options` ile kısıtlı. |
| `check.headers.x_frame_options_invalid` | `X-Frame-Options` has no valid value. | `X-Frame-Options` geçerli bir değer içermiyor. |
| `check.headers.frame_missing` | Framing is not restricted. | Çerçeve içinde gösterme kısıtlanmamış. |
| `check.headers.referrer_missing` | No valid `Referrer-Policy`. | Geçerli bir `Referrer-Policy` yok. |
| `check.headers.referrer_unsafe` | `Referrer-Policy` sends the full address to other sites. | `Referrer-Policy` adresin tamamını başka sitelere gönderiyor. |
| `check.headers.referrer_set` | `Referrer-Policy` limits the address sent to other sites. | `Referrer-Policy` başka sitelere gönderilen adresi sınırlıyor. |
| `check.headers.permissions_set` | A `Permissions-Policy` is sent. | Bir `Permissions-Policy` gönderiliyor. |
| `check.headers.permissions_missing` | No `Permissions-Policy`. | `Permissions-Policy` yok. |
| `check.csp.no_html` | No HTML page was received. | HTML sayfası alınmadı. |
| `check.csp.report_only` | Only a Report-Only CSP is sent; it blocks nothing. | Yalnızca Report-Only bir CSP gönderiliyor; hiçbir şeyi engellemiyor. |
| `check.csp.missing` | No Content-Security-Policy. | Content-Security-Policy yok. |
| `check.csp.no_policy` | There is no CSP to examine. | İncelenecek bir CSP yok. |
| `check.csp.enforced` | A Content-Security-Policy is enforced. | Bir Content-Security-Policy uygulanıyor. |
| `check.csp.script_unrestricted` | The CSP does not restrict scripts. | CSP betikleri kısıtlamıyor. |
| `check.csp.script_weak` | The CSP allows weak script sources: {sources}. | CSP zayıf betik kaynaklarına izin veriyor: {sources}. |
| `check.csp.object_unrestricted` | The CSP does not restrict plugins (no `object-src` or `default-src`). | CSP eklentileri kısıtlamıyor (`object-src` veya `default-src` yok). |
| `check.csp.object_weak` | `object-src` has a broad source: {sources}. | `object-src` geniş bir kaynak içeriyor: {sources}. |
| `check.csp.base_unrestricted` | The CSP does not restrict the base address (no `base-uri`). | CSP temel adresi kısıtlamıyor (`base-uri` yok). |
| `check.csp.base_weak` | `base-uri` has a broad source: {sources}. | `base-uri` geniş bir kaynak içeriyor: {sources}. |
| `check.csp.no_weakness` | No known weakness in this CSP directive. | Bu CSP yönergesinde bilinen bir zayıflık yok. |
| `check.cookies.none_set` | No cookie was set. Requests are sent without a session, so session cookies cannot be seen. | Çerez ayarlanmadı. İstekler oturumsuz gönderilir, bu yüzden oturum çerezleri görülemez. |
| `check.cookies.httponly_set` | Cookie {name}: has `HttpOnly`. | Çerez {name}: `HttpOnly` var. |
| `check.cookies.httponly_missing` | Cookie {name}: has no `HttpOnly`. | Çerez {name}: `HttpOnly` yok. |
| `check.cookies.secure_set` | Cookie {name}: has `Secure`. | Çerez {name}: `Secure` var. |
| `check.cookies.secure_missing` | Cookie {name}: has no `Secure`. | Çerez {name}: `Secure` yok. |
| `check.cookies.samesite_lax` | Cookie {name}: has `SameSite=Lax`. | Çerez {name}: `SameSite=Lax` var. |
| `check.cookies.samesite_strict` | Cookie {name}: has `SameSite=Strict`. | Çerez {name}: `SameSite=Strict` var. |
| `check.cookies.samesite_none` | Cookie {name}: has `SameSite=None`. | Çerez {name}: `SameSite=None` var. |
| `check.cookies.samesite_none_insecure` | Cookie {name}: has `SameSite=None` and no `Secure`. | Çerez {name}: `SameSite=None` var ve `Secure` yok. |
| `check.cookies.samesite_missing` | Cookie {name}: has no valid `SameSite`. | Çerez {name}: geçerli bir `SameSite` yok. |
| `check.cookies.domain_set` | Cookie {name}: is also sent to subdomains (`Domain` is set). | Çerez {name}: alt alan adlarına da gönderiliyor (`Domain` ayarlı). |
| `check.cookies.domain_missing` | Cookie {name}: is sent only to this host. | Çerez {name}: yalnızca bu sunucuya gönderiliyor. |
| `check.cors.no_response` | No response was received. | Yanıt alınmadı. |
| `check.cors.no_header` | No `Access-Control-Allow-Origin` without an `Origin` header. | `Origin` başlığı olmadan `Access-Control-Allow-Origin` gelmedi. |
| `check.cors.several_origins` | Several `Access-Control-Allow-Origin` headers; browsers reject this. | Birden çok `Access-Control-Allow-Origin` başlığı var; tarayıcılar bunu reddeder. |
| `check.cors.any_origin` | CORS allows any origin to read the response. | CORS her origin'in yanıtı okumasına izin veriyor. |
| `check.cors.any_origin_credentials` | CORS allows any origin, together with credentials. | CORS her origin'e credentials ile birlikte izin veriyor. |
| `check.cors.null_credentials` | CORS allows the origin `null`, together with credentials. | CORS `null` origin'ine credentials ile birlikte izin veriyor. |
| `check.cors.null` | CORS allows the origin `null`, without credentials. | CORS `null` origin'ine credentials olmadan izin veriyor. |
| `check.cors.one_origin` | CORS allows one specific origin. | CORS belirli bir origin'e izin veriyor. |
| `check.cors.one_origin_credentials` | CORS allows one specific origin, with credentials. | CORS belirli bir origin'e credentials ile birlikte izin veriyor. |
| `check.disclosure.no_response` | No suitable response was received. | Uygun bir yanıt alınmadı. |
| `check.disclosure.fields_incomplete` | Not all fields were recorded, and the recorded ones are not sensitive. | Alanların hepsi kaydedilmedi; kaydedilenler hassas değil. |
| `check.disclosure.no_sensitive_fields` | No field with a sensitive name. | Hassas adlı bir alan yok. |
| `check.disclosure.sensitive_fields` | The response has fields with sensitive names. | Yanıtta hassas adlı alanlar var. |
| `check.disclosure.cache_not_needed` | Judged only for responses with sensitive fields. | Yalnızca hassas alanlar içeren yanıtlarda değerlendirilir. |
| `check.disclosure.cache_protected` | `Cache-Control` protects the response with sensitive fields. | `Cache-Control`, hassas alanlar içeren yanıtı koruyor. |
| `check.disclosure.cache_unprotected` | A response with sensitive fields has neither `no-store` nor `private` with `no-cache`. | Hassas alanlar içeren bir yanıtta ne `no-store` ne de `private` ile birlikte `no-cache` var. |
| `check.disclosure.challenge_not_json` | The challenge was not returned as JSON. | Captcha, JSON olarak dönmedi. |
| `check.disclosure.challenge_answer` | The answer is sent together with the captcha question. | Cevap, captcha sorusuyla birlikte gönderiliyor. |
| `check.disclosure.not_all_fields` | Not all fields were recorded. | Alanların hepsi kaydedilmedi. |
| `check.disclosure.no_challenge_answer` | No filled answer field in the response. | Yanıtta dolu bir cevap alanı yok. |
| `check.disclosure.version_field` | The response has a top-level version field. | Yanıtın en üst düzeyinde bir sürüm alanı var. |
| `check.disclosure.no_version_field` | No top-level version field. | En üst düzeyde bir sürüm alanı yok. |
| `check.disclosure.no_server_header` | No `Server` or `X-Powered-By` header. | `Server` veya `X-Powered-By` başlığı yok. |
| `check.disclosure.server_version` | The server software is named with a version number in: {headers}. | Sunucu yazılımı sürüm numarasıyla yazıyor. Başlıklar: {headers}. |
| `check.disclosure.server_name` | The server software is named without a version number in: {headers}. | Sunucu yazılımı sürüm numarası olmadan yazıyor. Başlıklar: {headers}. |
| `check.disclosure.no_body` | The body of the error response is not available. | Hata yanıtının gövdesi elde yok. |
| `check.disclosure.stack_trace` | The error response contains a stack trace: {kinds}. | Hata yanıtında stack trace var: {kinds}. |
| `check.disclosure.no_stack_trace` | No known stack trace format in the error response. | Hata yanıtında bilinen bir stack trace biçimi yok. |
| `check.disclosure.framework_version` | The error response names a framework and its version. | Hata yanıtı bir framework'ün adını ve sürümünü yazıyor. |
| `check.disclosure.no_framework_version` | No known framework version in the error response. | Hata yanıtında bilinen bir framework sürümü yok. |
| `check.disclosure.source_map_default` | The address gives only the server's default response; there is no source map. | Adres yalnızca sunucunun varsayılan yanıtını veriyor; source map yok. |
| `check.disclosure.source_map_refused` | The source map is not available. | Source map'e erişilemiyor. |
| `check.disclosure.source_map_readable` | The source map can be read by anyone. | Source map'i herkes okuyabiliyor. |
| `check.disclosure.source_map_unclear` | The answer is neither a source map nor a clear refusal. | Yanıt ne bir source map ne de açık bir ret. |
| `check.probe.default_response` | Indistinguishable from the server's default response. | Sunucunun varsayılan yanıtından ayırt edilemiyor. |
| `check.disclosure.directory_listing` ⏳ | The answer is a directory listing: anyone can see the names of the files in this folder. GhostMap never requests the listed files (D29). | Yanıt bir dizin listesi: bu klasördeki dosyaların adlarını herkes görebiliyor. GhostMap listedeki dosyaları hiçbir zaman istemez (D29). |
| `check.disclosure.no_directory_listing` ⏳ | The answer is not a directory listing. | Yanıt bir dizin listesi değil. |
| `check.disclosure.weak_password_hashing` ⏳ | Password fields with values that look like MD5 or SHA-1 hashes: {fields}. | MD5 ya da SHA-1 özetine benzeyen değerler içeren parola alanları: {fields}. |
| `check.redirect.external_accepted` ⏳ | The redirect endpoint sends users to {destination}, a destination written in the code. | Yönlendirme uç noktası kullanıcıları koddaki bir hedefe, {destination} adresine gönderiyor. |
| `check.redirect.refused` ⏳ | The redirect endpoint did not send users to {destination}. | Yönlendirme uç noktası kullanıcıları {destination} adresine göndermedi. |
| `check.redirect.attempts_differ` ⏳ | The two attempts for {destination} answered differently; the result is not judged. | {destination} için iki deneme farklı yanıt verdi; sonuç değerlendirilmedi. |
| `check.redirect.attempt_failed` ⏳ | An attempt for {destination} failed or was repeated; the result is not judged. | {destination} için bir deneme başarısız oldu ya da tekrarlandı; sonuç değerlendirilmedi. |
| `check.redirect.no_response` ⏳ | No redirect request with a destination from the code was answered. | Koddan gelen bir hedefle yapılan hiçbir yönlendirme isteği yanıt almadı. |

## Kontrol notları

| Anahtar | English | Türkçe |
|---|---|---|
| `note.index_headers_inferred` | Path {path}: headers inferred from the canary request, not observed directly. | Yol {path}: başlıklar kanarya isteğinden çıkarıldı, doğrudan gözlenmedi. |
| `note.referrer_default` | Without this header, current browsers use `strict-origin-when-cross-origin`. | Bu başlık yoksa güncel tarayıcılar `strict-origin-when-cross-origin` kullanır. |
| `note.no_origin_sent` | GhostMap sends no `Origin` header, so it was not tested whether the server reflects the origin. | GhostMap `Origin` başlığı göndermez; sunucunun origin'i yansıtıp yansıtmadığı test edilmedi. |
| `note.wildcard_without_credentials` | `Access-Control-Allow-Origin: *` without credentials: browsers do not send cookies to such endpoints cross-origin. | `Access-Control-Allow-Origin: *`, credentials yok: tarayıcılar böyle uç noktalara başka bir origin'den çerez göndermez. |
| `note.wildcard_with_credentials` | Browsers reject the combination of `*` and credentials for requests with cookies. | Tarayıcılar, çerezli isteklerde `*` ve credentials birleşimini reddeder. |
| `note.served_over_http` | The target is served over HTTP. | Hedef HTTP üzerinden sunuluyor. |
| `note.samesite_default` | The default for `SameSite` differs between browsers. | `SameSite` varsayılanı tarayıcıya göre değişir. |
| `note.values_not_stored` | Values are not stored: a filled field may also hold a masked or sample value. | Değerler saklanmaz: dolu bir alanda maskelenmiş veya örnek bir değer de olabilir. |
| `note.fields_filled` | Filled: {fields}. | Dolu: {fields}. |
| `note.fields_empty` | Empty in every record: {fields}. | Her kayıtta boş: {fields}. |
| `note.fields_unknown` | Filled or empty is not known: {fields}. | Dolu mu boş mu bilinmiyor: {fields}. |
| `note.field_row.filled` ⏳ | {field}: filled; shape: {shapes}. | {field}: dolu; biçim: {shapes}. |
| `note.field_row.empty` ⏳ | {field}: empty. | {field}: boş. |
| `note.field_row.unknown` ⏳ | {field}: filled or empty is not known. | {field}: dolu mu boş mu bilinmiyor. |
| `note.listing_count.one` ⏳ | {count} entry is listed; {sensitive} of them look sensitive. | {count} öğe listeleniyor; bunlardan {sensitive} tanesi hassas görünüyor. |
| `note.listing_count.other` ⏳ | {count} entries are listed; {sensitive} of them look sensitive. | {count} öğe listeleniyor; bunlardan {sensitive} tanesi hassas görünüyor. |
| `note.listing_entry.plain` ⏳ | {name} | {name} |
| `note.listing_entry.sensitive_looking` ⏳ | {name} (looks sensitive) | {name} (hassas görünüyor) |
| `note.listing_more.one` ⏳ | {count} more entry is not shown. | {count} öğe daha gösterilmiyor. |
| `note.listing_more.other` ⏳ | {count} more entries are not shown. | {count} öğe daha gösterilmiyor. |
