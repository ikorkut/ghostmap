# GhostMap — Adım Adım Açıklamalar

Claude Code'un her görevden sonra yaptığı Türkçe açıklamaların kaydı. En yeni kayıt en altta.

---

## 2026-12-15 — Git kurulumu

**Yapılanlar:**
- Klasör bir git reposu değildi, `git init` çalıştırıldı.
- `.gitignore` oluşturuldu: `.venv/`, `__pycache__/`, `*.pyc`, `.pytest_cache/`, `evidence/raw/`, `research/js/`, `.env`
- Git kimliği bu repo için ayarlandı: `user.name` ve `user.email` İdil'in verdiği değerlerle (ayar sadece bu repoda geçerli, `--global` değil).
- Commit öncesi `git status` gösterildi; repoda sadece `.gitignore` ve `CLAUDE.md` vardı. Onaydan sonra `chore: add project rules and gitignore` mesajıyla commit edildi.
- Branch adı `main` yapıldı, `origin` olarak `https://github.com/ikorkut/ghostmap.git` eklendi.

**Push sorunu ve çözümü:**
- İlk `git push` GitHub kullanıcı adı ve şifre beklediği için Claude'un oturumunda takıldı ve durduruldu.
- Push, `! git push -u origin main` ile elle yapıldı. GitHub normal şifre kabul etmiyor; şifre yerine **Personal Access Token** girilmesi gerekiyor (GitHub → Settings → Developer settings).
- Kontrol: `git fetch` sonrası yerel `main` ile `origin/main` aynı commit'te.

**Co-Authored-By satırının kaldırılması:**
- Commit mesajının sonuna istenmeden bir `Co-Authored-By: Claude` satırı eklenmişti.
- `git commit --amend` ile mesaj düzeltildi, `git push --force-with-lease` ile GitHub güncellendi (`967917c → d91e033`).
- `--force-with-lease` neden: GitHub'da bizim görmediğimiz bir değişiklik varsa push'u durdurur; sade `--force` gibi körü körüne üzerine yazmaz.
- Bundan sonraki commit'lerde bu satır eklenmeyecek.

**AI_USAGE.md:**
- `CLAUDE.md` her görevden sonra `AI_USAGE.md`'ye kayıt istiyor. Dosya İngilizce oluşturuldu, ilk kayıt git kurulumu.
- `docs: add AI usage log` mesajıyla commit edilip push edildi (`940a5df`).

---

## 2026-12-15 — scope.py (R1)

**Eklenen dosyalar:**
- `src/ghostmap/scope.py`: kapsam koruması
- `tests/test_scope.py`: testler (73 test, hepsi geçti; ağa hiç bağlanmıyor)
- `src/ghostmap/__init__.py`: paket dosyası
- `pyproject.toml`: ilk proje dosyası. Sadece `pytest==9.1.1` ekli. `httpx`, `respx` gibi paketler ilgili modüllere geçince sorularak eklenecek.

**`scope.py` ne yapıyor:**
- **`check_url`**: Sadece `http://127.0.0.1:3000` ve `http://localhost:3000` kabul. Başka şema/host/port → `OutOfScopeError`. Ayrıca reddedilenler:
  - port yazılmamışsa,
  - adreste `user@` kısmı varsa,
  - boşluk, kontrol karakteri ya da `\` varsa. Neden: farklı URL kütüphaneleri bu karakterleri farklı yorumluyor; adres bize kapsam içinde görünüp istek başka yere gidebilir. Örnek: `http://127.0.0.1:3000\@evil.com` aslında `evil.com`'a gider.
- **`check_method`**: Sadece GET ve HEAD; `get` gibi küçük harf de kabul.
- **`check_redirect`**: Yönlendirmeyi takip etmez. Hedef adresi çıkarır, kapsam içinde mi bakar, kaydedilecek bir `RedirectCheck` döndürür. Kapsam dışı hedefte hata fırlatmaz, çünkü `CLAUDE.md` bunların kaydedilmesini istiyor.
- **`RequestBudget`**: Varsayılan 150 istek; bitince `BudgetExhaustedError`.
- **`RateLimiter`**: İki istek arası en az 0,2 sn. Saat ve bekleme fonksiyonu dışarıdan verilebiliyor; testler sahte saatle anında çalışıyor.
- **`ScopeGuard.before_request`**: Hepsini tek yerden çağırır: metot → URL → bütçe → bekleme. Sıra bilerek böyle: reddedilen istek bütçeden düşmez, bekleme yaratmaz. İleride `http.py` her istekten önce bunu çağıracak.

**İdil'in karar vermesi gereken noktalar:**
1. `127.1`, `[::1]`, `localhost.` gibi aynı makineyi gösteren başka yazımlar da reddediliyor (katı kural). İzin verilsin mi?
2. Metot kontrolü `scope.py`'de; `CLAUDE.md` yerini belirtmiyor, bu bir tasarım kararı.

---

## 2026-12-15 — Açıklamaların kaydı

- Bu dosya (`docs/aciklamalar.md`) oluşturuldu; önceki açıklamalar buraya aktarıldı.
- Bundan sonra her görevden sonraki Türkçe açıklama bu dosyanın sonuna eklenecek.

---

## 2026-12-15 — scope.py: alternatif yazımlar kararı

- **Karar (İdil):** `127.1`, `[::1]`, `localhost.` gibi alternatif yazımlar reddedilmeye devam ediyor.
- **Gerekçe:** Kapsam kontrolünde yalnızca bilinen iki yazımı (`127.0.0.1`, `localhost`) kabul eden dar bir beyaz liste, eşdeğer yazımları tanımaya çalışmaktan daha güvenli ve kanıtlanabilir.
- Gerekçe `scope.py`'nin başındaki docstring'e İngilizce olarak eklendi ("Design decision (İdil): ..."). Kod davranışı değişmedi, sadece açıklama eklendi.
- `AI_USAGE.md`'deki scope.py kaydının "İdil changed/decided" kısmına bu karar yazıldı.
- `pytest -q`: 73 passed.

---

## 2026-12-15 — scope.py: metot kontrolü kararı ve yönlendirme testleri

**Metot kontrolü (karar: İdil):**
- GET/HEAD kontrolü `scope.py`'de kalıyor. Gerekçe: kapsam sadece "nereye istek atabilirim" değil, "orada ne yapabilirim" sorusunu da kapsıyor.
- Gerekçe `scope.py` docstring'ine İngilizce eklendi.

**Yönlendirme testleri:**
- İki durum aslında zaten parametreli testlerde vardı (`//evil.com/path` ve `/login`). Ama protokolsüz durumda sadece "kapsam dışı" deniyordu; adresin neye çözüldüğü ve neden reddedildiği kontrol edilmiyordu.
- İki açık test eklendi:
  - `test_check_redirect_protocol_relative_is_out_of_scope`: `Location: //evil.com/x` → `http://evil.com/x` olarak çözülüyor (şema bizden, host evil.com), kapsam dışı ve red sebebinde `evil.com` geçiyor.
  - `test_check_redirect_relative_path_resolves_against_current_url`: `Location: /rest/x` → `http://127.0.0.1:3000/rest/x`, kapsam içi.
- **Kod değişikliği gerekmedi.** `check_redirect` `urljoin` kullandığı için ikisi de doğru çözülüyordu.
- `pytest -q`: 75 passed.

---

## 2026-12-15 — scope.py commit'i ve açıklamaların yerel kalması

- **Karar (İdil):** `docs/aciklamalar.md` GitHub'a gönderilmeyecek, sadece bilgisayarda kalacak.
- Dosya `.git/info/exclude` içine eklendi. Bu dosya `.gitignore` gibi çalışır ama **commit edilmez**, sadece bu bilgisayardaki repoda geçerlidir. Böylece notların adı bile GitHub'da görünmez.
- Dikkat: dosya git'te olmadığı için yedeği de yok. Klasör silinirse notlar da gider; istersen arada bir başka yere kopyala.
- Commit: `6e0402e feat(scope): add target allowlist, redirect check, budget and rate limit` (`scope.py`, `__init__.py`, `test_scope.py`, `pyproject.toml`, `AI_USAGE.md`). Push başarılı, yerel `main` = `origin/main`.

---

## 2026-12-15 — http.py

**Bağımlılıklar ve ortam:**
- `pyproject.toml`: `httpx==0.28.1` (çalışma zamanı), `respx==0.23.1` (sadece test). Sürümler sabitlendi.
- `respx` sistemde kurulu değildi. Kali'de sistem Python'una paket kurmak yerine projeye ait `.venv` oluşturuldu (zaten gitignore'da) ve `pip install -e '.[dev]'` ile kuruldu.
- Bundan sonra testler: `.venv/bin/pytest -q` (veya önce `source .venv/bin/activate`, sonra `pytest -q`).
- `pip install -e` bir `src/ghostmap.egg-info/` klasörü üretti; kurulum çıktısı olduğu için `.gitignore`'a `*.egg-info/` eklendi.

**`http.py` ne yapıyor:**
- **`GhostMapClient`**: Projede istek gönderen tek yer. Her istekten önce `ScopeGuard.before_request` çağrılıyor; böylece metot, adres, bütçe ve bekleme kuralları tek merkezden uygulanıyor.
- Güvenlik ayarları:
  - `follow_redirects=False`: Yönlendirmeler takip edilmez, sadece kaydedilir.
  - `trust_env=False`: Ortam değişkenlerindeki proxy ayarları yok sayılır; trafik ortam tarafından başka yere yönlendirilemez.
  - Her istekten sonra çerezler siliniyor: her gözlem bağımsız olsun, bir istekte gelen oturum bir sonrakine taşınmasın.
  - Zaman aşımı varsayılan 10 sn; sabit bir `User-Agent` gönderiliyor.
- **`HttpResult`**: Bir isteğin sonucu: metot, adres, durum kodu, başlıklar, gövde, süre ve `redirect`.
  - Başlıklar liste olarak tutuluyor, çünkü `Set-Cookie` gibi başlıklar birden fazla gelebilir; sözlük kullanılsa biri kaybolurdu. İleride çerez kontrolü için gerekli.
  - `redirect`: 301/302/303/307/308 ise `check_redirect` sonucu, değilse `None`. 304 (Not Modified) 3xx olsa da yönlendirme değil.
- **`RequestFailedError`**: Zaman aşımı veya bağlantı hatası. Başarısız istek de bütçeden düşüyor, çünkü gönderilmeye çalışıldı.

**Testler (29 yeni, toplam 104 passed):**
- Hepsi `respx` ile taklit ediliyor; eşleşmeyen bir istek ağa gitmek yerine hata veriyor.
- Kapsam dışı adres, POST/PUT/... ve bütçe aşımında isteğin **hiç gönderilmediği** kontrol ediliyor.
- Yönlendirmede hedef adresin **hiç çağrılmadığı** kontrol ediliyor.
- Çerez testi doğrulaması: `cookies.clear()` geçici olarak kaldırıldı, test başarısız oldu (yani test gerçekten işe yarıyor), sonra kod geri yüklendi.

---

## 2026-12-15 — http.py: İdil'in kararları uygulandı

**1. Başarısız istekler ve tekrar deneme**
- Başarısız istekler bütçeden düşmeye devam ediyor. Gerekçe (İdil): gönderilmeye çalışılan her istek hedefe yük bindirir; bütçe kontrolsüz otomasyonu önlemek için var.
- `http.py` asla otomatik tekrar denemiyor: `httpx.HTTPTransport(retries=0)` açıkça yazıldı. Tekrar deneme kararı üst katmanın; her deneme yine kapsam kontrolünden geçer ve bütçeden düşer (test: iki deneme → bütçe 2).
- **Önemli bulgu:** İlk yazdığım "tekrar denenmiyor" testi yetersizdi; `retries=3` yazınca da geçiyordu. Sebep: httpx tekrar denemeyi bağlantı katmanının içinde yapıyor, respx ise isteği bu katmanın üstünde yakalıyor; taklit edilen hata tekrar deneme mekanizmasına hiç ulaşmıyor. Ağa çıkmadan test etmek için ayarın kendisini kontrol eden bir test eklendi (`_pool._retries == 0`). Artık `retries=3` yazılırsa test başarısız oluyor.

**2. Çerezler**
- Her istekten sonra silinmeye devam ediyor. Gerekçe (İdil): gözlemler bağımsız olmalı, araç asla oturum açmış gibi davranmamalı.
- `Set-Cookie` başlıkları `HttpResult` içinde kaydediliyor (test var).

**3. Zaman aşımı**
- İkiye ayrıldı: bağlantı 3 sn (`connect_timeout`), okuma 10 sn (`read_timeout`). İkisi de parametre; ileride CLI'dan verilecek.
- httpx iki ayar daha istiyor: `write` (isteği gönderme süresi) okuma ile aynı, `pool` (boş bağlantı bekleme) bağlantı ile aynı tutuldu.
- `RequestFailedError` docstring'ine not: zaman aşımı ve bağlantı hataları raporda "inconclusive" olacak.

**4. Yanıt gövdesi boyut sınırı (yeni)**
- Varsayılan 10 MiB (10 × 1024 × 1024 bayt), `max_body_bytes` ile ayarlanabilir.
- Gövde parça parça okunuyor; sınır aşıldığı anda okuma duruyor ve `ResponseTooLargeError` fırlatılıyor. Gövde kesilip saklanmıyor.
- `ResponseTooLargeError`, `RequestFailedError`'ın alt türü: hem "başarısız" sayılıyor hem de sebebi açıkça belli. Bu istek de bütçeden düşüyor.
- Boyut **açıldıktan sonra** sayılıyor: küçük bir gzip yanıtı açılınca çok büyüyorsa (sıkıştırma bombası) yine yakalanıyor (test var).
- `Content-Length` başlığına bakılmıyor, sadece gerçekten okunan bayt sayılıyor. Sebep: HEAD isteğinde gövde yok ama `Content-Length` dosyanın boyutunu gösterir; ona bakılsaydı büyük dosyalara yapılan HEAD istekleri boşuna başarısız olurdu (test var).
- Doğrulama: boyut kontrolü kaldırılınca 2 test başarısız oldu.

**Sonuç:** `pytest -q` → 122 passed.

---

## 2026-12-15 — http.py commit'i

- Commit: `3fdef61 feat(http): add scoped httpx client wrapper` (`http.py`, `test_http.py`, `pyproject.toml`, `.gitignore`, `AI_USAGE.md`). Push başarılı, yerel `main` = `origin/main`.
- `docs/aciklamalar.md` commit'e girmedi (yerel kalıyor).
- Sıradaki modül (CLAUDE.md planı): `collector.py` — ana sayfayı alıp aynı kaynaktan gelen `<script src>` JS dosyalarını toplamak.

---

## 2026-12-15 — Araştırma: JS'den route ve API yolu çıkarma

**Ne yapıldı:**
- Kendi `GhostMapClient`'ımızla (sadece GET, 127.0.0.1:3000, bütçe 10) **4 istek** atıldı: `/`, `polyfills.js`, `scripts.js`, `main.js`. Dosyalar `research/js/` klasöründe (gitignore'da). Sonrası tamamen yerel inceleme.
- İngilizce rapor: `research/js-analysis.md`. `src/` altında hiçbir şey oluşturulmadı; geçici script'ler proje dışında kaldı.

**Önemli bulgular:**
- Her şey `main.js`'de (1,27 MB). Diğer iki dosyada API yolu yok.
- Kodda tırnak yerine neredeyse her yerde **backtick** (`` ` ``) var; sadece `"` veya `'` arayan regex hiçbir şey bulamaz.
- API çağrıları 4 kalıpta:
  - A: Servis sınıfında `host=this.hostServer+`/api/Products``, sonra `this.host+`/reviews`` gibi ekler. Tam yolu bulmak için hangi sınıfta olduğunu bilmek gerekiyor.
  - B: `this.hostServer+`/rest/user/login``.
  - C: `` `${this.hostServer}/rest/basket/${t}` ``. `/rest` ile başlamadığı için basit regex kaçırıyor.
  - D: `` `/rest/continue-code/apply/`+e ``, yani sona ID ekleniyor.
- `/rest` ve `/api` dışında da sunucu yolları var: `/file-upload`, `/profile`, `/dataerasure`, `/redirect?to=`, `/assets/i18n/`, `/socket.io`.
- Angular route'ları tek bir dizide (`path:`...``), 48 tane. `useHash: true` olduğu için bunlar `/#/...` adresinde; **sunucu yolu değiller**.
- Parametreli route'lar: istemcide `:id`, `:addressId` gibi. API'de `${t}` veya `+e` şeklinde; değişken adları küçültülmüş olduğu için anlamları okunamıyor.
- Source map yok.
- `<script src>` ile görünmeyen **12 dosya** var: 4 doğrudan import edilen chunk ve 8 sonradan yüklenen modül. İndirilmedi; içlerinde başka yollar olabilir.
- Bir route bilerek gizlenmiş (karakter kodlarıyla çalışma anında oluşturuluyor). Hiçbir regex bulamaz.
- Yanlış pozitifler: `/engine.io` ve `/socket.io` (kütüphane ayarı), `/10` ve `/2` (arayüz metni, "3/10" gibi), `/` ve `//` (URL yardımcıları), dış URL'ler, chunk dosya adları.

**Bir günde yapılabilir mi?**
- **Temel sürüm evet:** Üç tırnak türü, B/C/D kalıpları, route dizisi, bağlama göre sınıflandırma, parametreli yolları işaretleme, gürültü filtreleri ve sentetik testlerle bir günlük iş.
- **Tam sürüm 1,5–2 gün:** A kalıbında sınıf bazında `this.host` çözümleme, chunk dosyalarını takip etme ve bunların testleri eklenince süre uzar.

**Ana riskler:**
1. Gözden kaçan dosyalar: Toplayıcı sadece `<script src>`'ye bakarsa 12 dosyadaki yollar kaçar. Takip ederse en az 12 istek daha gider.
2. A kalıbı kırılgan: Küçültülmüş kodda "sınıfın sonu"nu bulmak tahmine dayalı. Yanlış çözümleme yanlış yol üretir.
3. İstemci ve sunucu karışabilir: `/search` hem route hem yol gibi görünüyor; ayrım sadece bağlamla yapılabiliyor.
4. Doğrulanmamış bir varsayım: Juice Shop bilinmeyen yollara muhtemelen ana sayfayı 200 ile döndürüyor. Doğruysa prober sahte "bulundu" sonuçları üretir; bu trust engine için önemli. Ek istek atılmadığı için test edilmedi.
5. Sürüme bağımlılık: Dosya adları her derlemede değişiyor ve kalıplar Juice Shop sürümüne bağlı. Testler gerçek `main.js` ile değil, sentetik örneklerle yazılmalı (CLAUDE.md kural 7).

**İdil'in vermesi gereken kararlar:**
1. Toplayıcı `import`/`import()` ile yüklenen chunk'ları takip etsin mi? Ederse bütçeden ne kadar ayrılsın?
2. Sınıflandırma kategorileri ne olsun? Örneğin: sunucu API'si / sunucu sayfası / istemci route'u / dış URL / gürültü.
3. A kalıbı: Sınıf bazında çözümleme mi yapılsın, yoksa ekler "çözülemedi" diye mi kaydedilsin?
4. Parametreli yollar nasıl gösterilsin (`{param}` gibi)? Sorgu parametreli yollar (`?email=`+t) nasıl ele alınsın?
5. Kodda POST/PUT/DELETE ile çağrılan yollar: Envantere yöntemiyle birlikte kaydedilsin mi? GET ile yoklansın mı, atlansın mı?
6. `main.js.map` için tek bir istek atılıp source map var mı diye bakılsın mı?

---

## 2026-12-15 — decisions.md ve collector.py

**decisions.md:**
- D1–D8 kararları "Decision / Rationale / Consequences" biçiminde yazıldı.
- D4 İdil'in düzeltmesiyle güncellendi: sabit sorgu değerleri saklanıyor ve yol sorgusuyla birlikte yoklanıyor; dinamik değerler hiç saklanmıyor; sır gibi görünen sabitler maskeleniyor ve yoklanmıyor.
- D1'e eklenenler: derinlik tanımı, ana sayfa isteğinin 25'e dahil olması, modulepreload, katı origin, `.mjs`, Content-Type kontrolü, içeriğin serileştirilmemesi.
- D7'deki hash sorusu prober aşamasına bırakıldı.

**collector.py ne yapıyor:**
- Ana sayfayı alıyor (1. istek). Alınamazsa `CollectorError`.
- Derinlik 0: `<script src>` ve `<link rel="modulepreload">`. Sonra import'ları takip ediyor: `from"x"`, `import"x"`, `export ... from"x"`, `import("x")`; üç tırnak türü de destekleniyor.
- Genişlik öncelikli (BFS) çalışıyor: sınıra gelince önce sığ dosyalar alınmış oluyor.
- Bir dosyanın indirilmesi için:
  - origin taban adresle aynı olmalı (localhost ≠ 127.0.0.1),
  - `.js`/`.mjs` olmalı,
  - derinlik ≤ 2 olmalı,
  - collector'ın 25 isteği dolmamış olmalı,
  - daha önce görülmemiş olmalı.
- Kabul için yanıt 200 olmalı, yönlendirme olmamalı ve Content-Type JavaScript olmalı (soft-404 koruması).
- Alınmayan her şey bir sebeple `skipped` listesine giriyor (`cross_origin`, `depth_limit`, `file_limit`, `unexpected_content_type`…). Raporda neyin neden atlandığı görünecek.
- `content` ve `index_html` sadece bellekte, extractor için duruyor. `model_dump`/JSON'a girmiyor; kalıcı kayıtta yalnızca `sha256` ve `size` var.
- Modeller pydantic ile yazıldı (`pydantic==2.13.5` eklendi).

**Önemli bulgu ve düzeltme:**
- Gerçek `main.js` üzerinde, ağa çıkmadan bir deneme yapıldı. 12 chunk'ın hepsi bulundu ama 3 sahte "import" de çıktı (`,a,`, `+t.name,`).
- Sebep: küçültülmüş kodda bir metin "from" ile bitip ardından değişken birleştirilince regex iki ayrı metnin tırnaklarını eşleştiriyor.
- Çözüm: Sadece modül yolu şeklindeki değerleri kabul eden bir filtre (`_SPECIFIER_SHAPE`). Sentetik test eklendi; gerçek dosyada artık tam 12 sonuç var.

**Testler:**
- 42 yeni test, toplam **164 passed**.
- Testler sentetik HTML/JS ile yazıldı, gerçek `main.js` kullanılmadı.
- Kapsanan durumlar: import zinciri, derinlik sınırı, dosya sınırı (30 chunk → 24 dosya, 25 istek), farklı origin, döngüsel import, ortak chunk, soft-404 (`text/html` dönen chunk), hata kodları, yönlendirme, zaman aşımı, global bütçe ve serileştirme.
- Doğrulama: 6 koruma (Content-Type, derinlik, origin, serileştirme, dosya sınırı, tekrar önleme) tek tek bozuldu; her seferinde testler başarısız oldu.

**Risk:** Juice Shop JS dosyalarını hangi Content-Type ile sunuyor, araştırmada kaydedilmedi. `application/x-javascript` gibi bir değer gelirse dosyalar `unexpected_content_type` olarak atlanır. İlk gerçek çalıştırmada `skipped` listesinden görülür.

---

## 2026-12-15 — Commit öncesi düzeltmeler

- **Content-Type listesi genişletildi:** `application/javascript`, `text/javascript`, `application/x-javascript`, `text/ecmascript`, `application/ecmascript` (charset parametresiyle birlikte). Bunların hepsi için test var. Reddedilenlerin testi de güncellendi: `text/html`, `text/plain`, `application/json`, `application/octet-stream`, `text/jscript` ve boş değer.
- D1'deki risk notu güncellendi: Listede olmayan bir tür (örn. `application/octet-stream`) gelirse dosya `unexpected_content_type` ile atlanır ve raporda görünür.
- Git kurulum kaydından e-posta adresi silindi. Bu dosya artık commit ediliyor (öğrenme günlüğü ve karar sürecinin kanıtı); `.git/info/exclude`'dan çıkarıldı.
- `research/js-analysis.md` başına kaynak notu eklendi: Kod parçaları OWASP Juice Shop'tan, MIT lisansı. Telif satırı hafızadan değil, indirilen `index.html`'deki lisans başlığından birebir alındı (`Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors`, `SPDX-License-Identifier: MIT`).
- `pytest -q`: 171 passed.

---

## 2026-12-15 — Git geçmişindeki e-posta adresinin değiştirilmesi

**Ne yapıldı:**
- `git config user.email` GitHub noreply adresine çevrildi (sadece bu repo).
- 6 commit'in yazar ve committer e-postası `git filter-branch --env-filter` ile güncellendi. İsim, tarih, mesaj ve dosyalar değişmedi.
- `rebase --reset-author` kullanılmadı, çünkü commit tarihlerini bugüne çekerdi.
- Push öncesi kontroller:
  - eski adres 0 commit'te, 0 dosyada ve 0 mesajda kaldı,
  - eski ve yeni HEAD arasındaki `git diff` boş,
  - commit sayısı 6 → 6,
  - tarihler ve mesajlar aynı.
- `git push --force-with-lease` ile gönderildi, `git fetch` ile GitHub'daki durum doğrulandı. Sonra `filter-branch`'in bıraktığı `refs/original` silindi.
- `--force-with-lease` neden: GitHub'da bizim görmediğimiz bir değişiklik varsa push'u durdurur.
- Repo private olduğu için GitHub Support'tan önbellek temizliği istenmedi.
- GitHub'da "Keep my email addresses private" ve "Block command line pushes that expose my email" açıldı (İdil).

**Hash eşleme tablosu** (bu dosyadaki ve `AI_USAGE.md`'deki eski kayıtlar değiştirilmedi; oralarda geçen eski hash'lerin yenisi burada):

| Eski | Yeni | Commit |
|------|------|--------|
| `d91e033` | `e36debd` | chore: add project rules and gitignore |
| `940a5df` | `e1ce5c5` | docs: add AI usage log |
| `6e0402e` | `5c71e12` | feat(scope): add target allowlist, redirect check, budget and rate limit |
| `3fdef61` | `a05a789` | feat(http): add scoped httpx client wrapper |
| `4e4cc57` | `82b6b1c` | docs: add design decisions and JS extraction research |
| `e3b8dd4` | `fb4150e` | feat(collector): collect same-origin scripts and follow module imports |

Not: `967917c` (Co-Authored-By satırı kaldırılmadan önceki ilk commit) zaten daha önce `d91e033` ile değiştirilmişti; artık karşılığı `e36debd`.

**⏰ HATIRLATMA — 2026-12-22:**
Yedek dosyasını sil: `~/projects/ghostmap-backup-2026-12-15.bundle`
(Eski geçmişi ve eski e-posta adresini içeriyor. Geçmiş değişikliği 2026-12-15'te doğrulandı; bir hafta içinde sorun çıkmazsa `rm ~/projects/ghostmap-backup-2026-12-15.bundle`.)

---

## 2026-12-15 — extractor.py, 1. adım (B/C/D, route'lar, navigate/routerLink, sunucu sayfaları, gürültü)

**Belgeler:**
- `decisions.md`'ye D9–D12 eklendi:
  - D9: Yapı ve sıra.
  - D10: Sır kuralı ve URL istisnası.
  - D11: `/redirect?to=` tek örnekle yoklanacak, `to=` parametresine asla kendi değerimiz konmayacak.
  - D12: Güven sırası, Angular parametre adları, i18n adayı, matcher kaydı.
- `CLAUDE.md` Architecture bölümüne `jsscan.py` ve `redaction.py` eklendi; collector satırı güncellendi.
- `research/js-analysis.md`'ye tarihli bir "Correction" notu eklendi: `${L$.hostServer}` kalıbı ve kaçırılan 4 adet `/rest/2fa/*` uç noktası, nasıl bulunduğuyla birlikte.

**Yeni modüller:**
- `jsscan.py`: Küçük bir JS okuyucu. String, template (iç içe dahil), yorum, regex ve parantezleri tanıyor; bir ifadenin nerede bittiğini buluyor. Okuyamazsa tahmin etmiyor, `None` dönüyor.
- `redaction.py`: Sır tespiti (JWT, 32+ hex, harf ve rakamlı 24+ karakter, belirli parametre adları; URL istisnası) ve kod parçalarının maskelenmesi.
  - Ek: CLAUDE.md kural 6 gereği e-posta adresleri de maskeleniyor.
- `models.py`: `Candidate`, `QueryParam`, `SourceRef`, `UnextractableRoute`, `ExtractionResult`.
  - `probe_eligible` ve `probe_block_reasons` sadece decisions.md'deki sabit kurallardan hesaplanıyor; trust kuralı değil.
- `extractor.py`: Regex bağlamı buluyor, `jsscan` ifadeyi okuyor, ifade `+` işaretlerinden parçalara ayrılıyor, sonra normalize edilip birleştiriliyor (dedup).
  - Kalıplar: B/C/D, route dizisi, route nesnesi, navigate, routerLink, location, href, url/uploader, i18n, sweep.
  - A kalıbı ve yerel değişkenler bu adımda `unresolved` olarak kaydediliyor.

**Gerçek main.js üzerinde deneme (ağa çıkmadan) ve düzeltilen iki sorun:**
- `[`href`,`/#/wallet-web3`]` sunucu sayfası `/` sanılıyordu. Hash routing'de bu bir istemci route'u; `#/` içeren bağlantılar artık `client_route` olarak sınıflandırılıyor (test var).
- Tek başına `https://` metni dış URL sayılıyordu; yeni gürültü kuralı: `incomplete_url`.
- Sonuç: 49 server_api, 11 server_page, 53 client_route, 17 external_url, 53 gürültü, 2 matcher kaydı; 16 aday yoklanabilir.

**Testler:**
- 157 yeni test, toplam **328 passed**. Hepsi sentetik JS ile yazıldı.
- Yazdığım bir test (`test_result_serialisation_has_no_file_content`) içindeki `or` yüzünden her zaman geçiyordu; gerçekten ölçen bir testle değiştirildi.
- Bir redaction testi yanlış beklenti içeriyordu (31 karakterlik hex zaten "harf ve rakamlı 24+" kuralına takılıyor); sınır testi sadece rakamlarla düzeltildi.
- Mutasyon kontrolü: 7 koruma tek tek bozuldu (route kardeş anahtarları, redirect kuralı, sorgu maskeleme, sweep'in tüketilmiş alanları atlaması, hash route, kod parçası maskeleme, base'in yalnızca başta sayılması); her seferinde testler başarısız oldu.

**jsscan ölçümü — gerçek main.js, ağa çıkmadan (sentetik testlerden ayrı):**
- Dosya: 1.273.593 karakter.
- (1) Extractor'ın kullandığı bağlamlar: **290 ifade okundu, 0 okunamadı.**
- (2) Zorlama testi — dosyadaki her `isim(` konumundan sonra okuma: **28.294 konum, 43 okunamadı (%0,15).**
  - 42'si bilerek konan 5.000 karakter sınırından: 5.081–817.473 karakterlik modül ve bileşen gövdeleri.
  - 1'i ölçüm yönteminden: o `(` aslında bir CSS metninin içindeydi (`calc(100% / 0.75 …)`); okumaya string'in ortasından başlanmıştı. Gerçek kod konumlarında okuyucu hatası yok.
- (3) A kalıbı için sınıf gövdeleri: **393 sınıf, 393'ü dengeli okundu, 0 okunamadı.**

---

## Yarın

Yarın: manual spot check, ardından A kalıbı.

---

## Manual spot check (2026-12-16)

Extractor 1. adımının sonuçlarından 12 adayı İdil `main.js` ile elle karşılaştırdı.

**Sonuç: 12 aday, 11 doğru, 1 yanlış sınıflandırma bulundu ve düzeltildi.**

- 1–11 doğru.
  - 4 (`/file-upload`): POST bir varsayım olduğu için güvenin medium olması doğru.
  - 6 (`/profile`): iki kaynağın birleşip korunması doğru.
- 12 (`/api/Products`) yanlış: gürültü değil, bir servis sınıfının kök adresi. `concat_fragment` kuralı bu adresleri gürültüye atıyordu. Bu yüzden rapordaki gürültü sayısı yanıltıcıydı ve A çözümlemesi başarısız olursa kök adres kaybolacaktı.
- `concat_fragment` ile elenen 27 adayın 24'ü servis kök adresi, 3'ü yerel değişkendeki son ekti (`/submitKey`, `/walletExploitAddress`, `/walletNFTVerify`).
- Eski testlerden biri bu yanlış davranışı doğru kabul ediyordu. Testlerin geçmesi tek başına yetmedi; hatayı elle kontrol buldu.

Karar: `decisions.md` D13. Fikir listesi: `docs/backlog.md`.

---

## extractor.py — 2. adım: A kalıbı (2026-12-16)

**Ne yapıyor?**
1. Dosyadaki `class…{` gövdelerinin başını ve sonunu bulur.
2. Her sınıfta `host=X.hostServer+…` atamasını okur. Bu adres `service_base` olarak kaydedilir.
3. `this.host` görünce, çağrıyı saran **en içteki** sınıfın kök adresini yerine koyar.
4. `http.post(r, …)` gibi çağrılarda `r`'nin aynı metottaki tanımını bulur.

**Neden medium güven?** Sınıf sınırı ve değişken takibi sezgiseldir; JavaScript gerçekten çalıştırılmıyor.

**Tahmin etmediği durumlar** (`unresolved` kalır, nedeni yazılır): sınıf bulunamadı, sınıfta `host` yok, birden fazla farklı `host` var, `host` okunamıyor, değişken bulunamadı, değişken yeniden atanmış, değişkenin değeri sabit bir adresle başlamıyor.

**Gerçek `main.js` üzerinde (çevrimdışı) önce ve sonra:**

| | 1. adım | 2. adım |
|---|---|---|
| unresolved aday | 20 | 1 |
| unresolved çağrı | 63 | 1 |
| server_api | 49 | 100 |
| gürültü | 53 | 26 |
| `concat_fragment` | 27 | 0 |
| yoklanabilir | 16 | 37 |

Kalan tek `unresolved`: `fetchNotification(t){return this.http.get(t)}`. Adres metoda dışarıdan parametre olarak geliyor.

**Kontroller:** 353 test geçti. 8 koruma tek tek bozuldu, 8'i de testlerce yakalandı. Extractor'dan bağımsız bir regex ile 59 `this.host` çağrısı karşılaştırıldı, fark çıkmadı. Ağa istek gönderilmedi.

---

## D14: yoklama dışı listesi ve inceleme kuralı (2026-12-16)

**Neden?** GET'in yan etkisiz olması beklenir ama her uygulama buna uymaz. İki katman var (`src/ghostmap/probe_policy.py`):

1. **Yoklama dışı listesi:** Buradaki yollar hiçbir zaman yoklanmaz, onay da bunu değiştirmez. İlk madde `GET /rest/web3/nftMintListen`.
2. **İnceleme kuralı:** Adında eylem bildiren bir kelime (listen, start, delete, mint…) geçen GET adayına `needs_review` eklenir. İdil tam olarak o isteği onaylarsa yoklanabilir.

**Neden kelimeyi metnin her yerinde arıyoruz?** Fazladan eşleşme yalnızca bir elle inceleme demektir; kaçırılan yan etkili bir istek daha pahalıdır.

**Sonuç:** yoklanabilir aday 37'den 35'e indi. `nftMintListen` yasaklandı, `/api/Challenges/?key=nftMintChallenge` incelemeye düştü.

**Sınırı:** Kelime listesi her yan etkiyi yakalayamaz. Bu yüzden prober'dan önce tam listeyi İdil onaylıyor.

---

## Rules of engagement onayı ve D15 (2026-12-16)

İdil 35 adaylık listeyi inceledi. Onaylı liste `docs/rules-of-engagement.md` dosyasında.

**Kararlar**
- `saveLoginIp` ve `repeat-notification` yasak listesine eklendi.
- `save`, `repeat`, `erasure`, `register` kelime listesine eklendi.
- Elle onaylananlar: `/dataerasure`, `/rest/passkey/register-options`, `/api/Challenges/?key=nftMintChallenge`. Gerekçeler kodda ve belgede yazıyor.
- Captcha istekleri kaldı: gerçek tarayıcı da aynı istekleri atıyor.
- Resmi çalıştırma, Kali'nin dış ağ bağlantısı kapalıyken yapılacak.

**Sayı:** 35 − 2 (yasaklanan) + 1 (onaylanan `nftMintChallenge`) = **34 yoklanabilir aday**.

**D15 ne yapıyor?** Kodda `http.get(adres,{params:e})` varsa Angular bu değerleri adrese çalışma anında ekler. Biz bu değerleri bilmiyoruz ve uydurmuyoruz; parametresiz soruyoruz. Extractor `has_runtime_params` alanını kaydediyor, rapor da "probe differs from the code's request: runtime params omitted" notunu gösterecek. 34 adayın 6'sında bu not var.

**Sınırı:** Seçenekler değişkenle verilirse (`http.get(adres, secenekler)`) algılanmaz. Şu anki `main.js`'de yoklanabilir adaylar arasında böyle bir çağrı yok.

**Kontroller:** 399 test geçti, 5 yeni koruma bozma denemesinin hepsi yakalandı. Ağa istek gönderilmedi.

---

## D16: onaylı liste kodda da uygulanıyor (2026-12-16)

**Neden?** Liste yalnızca belgede dursaydı, değişen bir `main.js`'den çıkan yeni aday onaysız yoklanabilirdi.

- `policy/approved_probes.json`: 34 istek, gerekçeleri ve onaylanan `main.js`'in SHA-256 değeri.
- Bir istek hem kurallara göre yoklanabilir **hem de** listede olmalı. Listede yoksa `not_approved`.
- Hash tutmazsa veya `main.js` toplanamadıysa hiç yoklama yapılmaz: "re-approval required".
- Dosya yoksa veya bozuksa hata verilir; "her şeye izin ver" gibi bir varsayılan yok.
- Bir test, belge ile JSON dosyasının aynı olduğunu kontrol ediyor.

Yükleme ve kontrol fonksiyonları `probe_policy.py`'de hazır. Prober yazıldığında ilk istekten önce bunları çağıracak.

---

## prober.py ve fingerprint.py (2026-12-16)

**Ne yapıyor?** Onaylı istekleri gönderir ve gördüğünü kaydeder. "Bu bir bulgu mu?" sorusuna cevap vermez; o `trust.py`'nin işi.

**Akış**
1. Toplanan bütün JS dosyalarının listesi (URL + SHA-256) onaylı manifestoyla karşılaştırılır. Bir dosya değiştiyse, eklendiyse veya çıktıysa hiç istek gitmez.
2. Açılış kanaryaları: her alanda (`/`, `/rest`, `/api`) 2 rastgele, var olmayan yol.
3. `main.js.map` için bir istek.
4. 1. tur, 2. tur; sonuçlar farklıysa veya biri hata verdiyse 3. deneme.
5. Kapanış kanaryaları: her alana 1 tane.

**Kanarya nedir?** Var olmadığını bildiğimiz bir yola istek atıp "sunucu bilmediği yola ne cevap veriyor?" sorusunu ölçmek. Bir yanıt kanaryayla aynıysa "bu yol var" diyemeyiz.

**Kapanış kanaryası neden var?** Sunucunun varsayılan yanıtı tarama sırasında değişirse bütün karşılaştırmalar geçersiz olur. Araç kendi ölçüm koşullarını da doğruluyor: "baseline drift detected – results may be unreliable".

**Normalleştirme neden sınırlı?** Yalnızca istenen yol, ISO tarih/saat ve UUID siliniyor. Bütün sayıları silseydik farklı veriler aynı görünürdü.

**Bütçe:** en fazla 137/150. Kapanış kanaryaları için 3 istek hep ayrılıyor.

**Yol üstünde bulunan iki hata**
- `http.py`: bozuk sıkıştırılmış bir yanıt taramayı çökertirdi. Artık `invalid_response` olarak kaydediliyor.
- `scope.py`: `Location: http://[` gibi bozuk bir başlık taramayı çökertirdi. Artık kapsam dışı sayılıyor.

**Kontroller:** 517 test geçti. 27 koruma bozma denemesinin 25'i ilk seferde yakalandı. Kaçan 2'si için test eklendi ve onlar da yakalandı. Ağa istek gönderilmedi.

**Sıradaki:** onaylı manifestoda şimdilik yalnızca `main.js` var, bu yüzden prober canlı çalıştırmada bilerek durur. Önce yalnızca collector + extractor çalışacak, yeni adayları ve tam manifestoyu İdil onaylayacak.

---

## Ön çalıştırma, tam manifesto ve D18 (2026-12-16)

**Ön çalıştırma:** yalnızca collector + extractor, 19 GET, yoklama yok. 18 JS dosyası toplandı. `main.js` araştırmadakiyle birebir aynı. 34 onaylı adayın hepsi bulundu.

**İdil'in kararları**
- 18 dosyalık manifesto onaylandı. Onay, kurulu Juice Shop imajı (20.5.0) için geçerli; resmi sürüm farklıysa yeniden onay gerekir.
- `hackingInstructor.png` onaylanmadı, raporda `not_approved` olarak görünecek.

**D18: extractor'da düzeltilen üç eksik**
1. `fetch(...)` artık tanınıyor. `method` yoksa GET; seçenekler okunamıyorsa metot "bilinmiyor".
2. Yalnızca `/` ile başladığı için route sanılan metinler artık `unclassified`. Aynı yol gerçek bir route ise onun ek kaynağı oluyor.
3. `Invalid path: ` gibi hata metinleri artık `path:` anahtarı sanılmıyor. Anahtar sayılması için hemen öncesinde `{` veya `,` olmalı.

**Önce ve sonra (18 dosya, çevrimdışı)**

| | Önce | Sonra |
|---|---|---|
| client_route | 63 | 52 |
| unclassified | – | 11 |
| okunamayan ifade | 3 | 0 |
| "runtime params omitted" notu | 6 | 5 |
| onaylı ve yoklanabilir | 34 | 34 (aynı istekler) |

`/api/Challenges/` notu kalktı, çünkü kod bu adresi `fetch` ile parametresiz de çağırıyor. Bu aday ve `/rest/admin/application-configuration` artık high güvende; bu yalnızca yoklama sırasını etkiler.

**Anahtar sayımı:** 91 dış adresin 0'ında sır var. Anahtarlar adresin içinde değil, ayrı sabitlerde duruyor. Ayrıntı `backlog.md`'de, değerler yazılmadı.

**Kontroller:** 540 test geçti, 9 koruma bozma denemesinin hepsi yakalandı.

---

## evidence.py ve cli.py (2026-12-16)

**Hash zinciri nedir?** Her kayıt, bir önceki kaydın hash'ini de içerir. Ortadaki bir kayıt değişirse, silinirse veya yeri değişirse zincir orada kopar. `ghostmap verify` ilk bozuk kaydı söyler.

**Canonical JSON neden gerekli?** Aynı veri farklı boşluk veya anahtar sırasıyla yazılırsa hash'i değişir. Bu yüzden tek bir yazım biçimi var: sıralı anahtar, boşluksuz, UTF-8, ondalık sayı yok.

**Zincirin sınırı:** Klasöre yazabilen biri bütün zinciri baştan hesaplayabilir. Buna karşı tek koruma, son hash'i klasörün dışında saklamaktır. Resmi çalıştırmada hash hem git'teki `evidence/heads/` dosyasına hem de depo dışına (organizatöre mesaj ve PDF rapor) yazılacak.

**Mühür (`run_end`):** Son kayıttır. Yoksa çalıştırma yarım kalmıştır: `incomplete`.

**Geç maskeleme:** Her metin yazılmadan önce JWT ve e-posta için bir kez daha taranır. Bulunursa maskelenir ve kayıt `late_redaction: true` olur. Uyarı hem `scan` hem `verify` çıktısında görünür, çünkü önceki katmanda bir açık olduğunu gösterir.

**Komutlar**
- `ghostmap scan --name trial`
- `ghostmap verify evidence/raw/<tarih>-trial --expected-head <hash>`

Hedefi, bütçeyi veya onayı değiştiren seçenek yok. `--official`, internet çıkışı açıksa veya git temiz değilse başlamaz.

**Kontroller:** 642 test geçti. 29 koruma bozma denemesinde iki test eksiği ve bir gereksiz kod bulundu; eksikler tamamlandı, gereksiz kod silindi. Ağa istek gönderilmedi.

**Yeni kararlar:** D19 (kanıt zinciri ve komutlar), D20 (pasif JS gözlemleri, planlandı).

**Deneme çalıştırmasından sonra:** `evidence/raw/prerun-2026-12-16/` silinecek. Önce İdil'e hatırlatılacak.

**Sabit sürümler (D21):** `pyproject.toml` yalnızca doğrudan kullandığımız paketleri sabitliyor. `requirements.lock`, onların getirdiği yan paketleri de tam sürümleriyle sabitliyor. Böylece aracı başka bir makineye kuran biri aynı ortamı elde eder. Sıfırdan kurulan bir ortamda denendi: sürümler aynı, 642 test geçti.

---

## İlk deneme çalıştırması ve sonrası (2026-12-16)

**Sonuç:** 99 istek, 34/34 onaylı yoklama, kapanış kanaryaları `stable`, geç maskeleme 0, zincir `valid`.

**Öğrendiklerimiz**
- `/` altındaki bilinmeyen yollar 200 ve ana sayfa döndürüyor (soft-404). `/rest` ve `/api` ise 500 döndürüyor.
- `/main.js.map` 200 döndü ama kanaryayla birebir aynıydı: yanlış alarm önlendi.
- `similar` hiç çıkmadı. Sınırı %0 ile %100 arasında değiştirmek hiçbir sonucu değiştirmedi; yani %5 bu hedefte doğrulanmış değil. Kalıyor.

**Değişiklikler**
- JSON alanlarında artık tür ve boş/dolu bilgisi var. Değer ve uzunluk yazılmıyor: uzunluk bile bilgi sızdırabilir (parola hash'inin uzunluğu algoritmayı ele verir). `0` ve `false` boş sayılmaz, çünkü birer değerdir.
- Eşleşme yoksa kanarya adı yazılmıyor.
- Toplanan JS dosyaları `research/js/` altına taşındı (hash'leri manifestoyla doğrulandı), ön çalıştırma klasörü silindi. Dosyalar herkese açık kod, ama kanıt klasöründe durmamalı; D20 için çevrimdışı gerekiyorlar.
- `docs/story-notes.md`: hikayeli README için malzeme.

**Kontroller:** 659 test geçti. 6 koruma bozma denemesinin biri eksik bir test gösterdi; test eklendi.

---

## checks/ birinci grup: headers, csp, cookies, cors (2026-12-16)

**Ne yapıyor?** Daha önce alınmış yanıtların başlıklarını okur, yeni istek göndermez. Önem derecesi vermez; o `trust.py`'nin işi.

**Dosyalar**
- `checks/base.py`: ortak parçalar. `Response` (okunan yanıt), `Fact` (tek gözlem), `group` (aynı gözlemleri tek sonuçta toplar).
- `checks/headers.py`, `csp.py`, `cookies.py`, `cors.py`: kontroller.
- `checks/__init__.py`: hepsini çalıştırır, varsayılan yanıtla eşleşen yolları eler.

**Anlatırken işe yarayacak noktalar**
- **Çerez yoksa neden `pass` değil?** Oturumsuz bakıyoruz; görmemek, güvenli olduğunu göstermez.
- **HSTS neden `not_applicable`?** Tarayıcılar bu başlığı HTTP'de yok sayar.
- **İki CSP varsa?** Tarayıcı ikisini de uygular. Zayıflık ancak o yönergeyi içeren bütün politikalarda varsa sayılır.
- **Nonce varsa `unsafe-inline` neden sorun değil?** Tarayıcı o zaman `unsafe-inline`'ı yok sayar. Nonce maskelenmiş olsa da tanınır.
- **CORS `*`:** Kimlik bilgisi olmadan tarayıcı çerez göndermez. Bu bağlam, trust kuralları kullansın diye sonuca eklenir.

**Kanıt:** Her sonuç zincire `check` kaydı olarak yazılır. `verify`, bu kayıtların gösterdiği kanıtların var olduğunu da kontrol eder.

**Kontroller:** 742 test geçti. 18 koruma bozma denemesinden 17'si yakalandı; kaçan biri için test sıkılaştırıldı. Yeni karar: D22.

---

## checks/ ikinci grup: disclosure ve çevrimdışı okuma (2026-12-16)

**`checks/disclosure.py`**
- **Hassas alanlar:** Alan adının son parçasını kelimelere ayırır ve son kelimeye ya da son iki kelimeye bakar (`resetPasswordToken` → token, hassas; `passwordPolicy` → policy, değil). `privacyContactEmail` herkese açık iletişim adresi olduğu için istisnadır. Dolu, boş veya bilinmeyen alanlar ayrı yazılır. Dolu olması gerçek bir değer olduğunu kanıtlamaz; maskeli veya örnek değer de olabilir.
- **Önbellek kuralı:** Yalnızca hassas alanlı yanıtlarda `no-store` veya `private` + `no-cache` arar.
- **Captcha:** Cevap soruyla birlikte geliyorsa `issue`. Yalnızca captcha yollarında.
- **Stack trace:** En az iki "çerçeve" satırı arar, tek benzer satır yetmez. Kanaryaların hata sayfaları da incelenir. Metin hiçbir yere yazılmaz.
- **Sürüm bilgisi:** En üst düzey `version` alanı, `Server`/`X-Powered-By` ve hata sayfasındaki framework sürümü.
- **Source map:** Varsayılan yanıt geliyorsa `pass`.

**`checks/offline.py`:** Kontrolleri saklanan kanıt üzerinde yeniden çalıştırır. Ana sayfa başlıkları eski kanıtta yoksa kanaryadan **çıkarım** yapar ve bunu sonuçta açıkça yazar. Resmi çalıştırma kanıtında çıkarım yapmaz; `scan` bu modülü hiç kullanmaz.

**Derinlik düzeltmesi:** 4 düzeyden derin JSON alanları iz bırakmadan atlanıyordu. Artık kayda geçiyor ve sonuç `inconclusive` oluyor. Görmediğimiz veriye `pass` diyemeyiz.

**Kontroller:** 854 test geçti. 26 koruma bozma denemesinin 25'i yakalandı, kaçan biri için test eklendi.

**Sırada:** `trial-2`. Stack trace ve dolu/boş bilgisi ancak yeni taramada görülebilir.

---

## trial-2 sonuçları (2026-12-16)

**Sonuç:** 98 istek, 34/34 yoklama, zincir `valid`, geç maskeleme 0. İki denemenin durum kodları, türleri ve boyutları aynı.

- **`/rest/memories/`:** `email`, `password`, `deluxeToken` en az bir kayıtta dolu; `totpSecret` ve `lastLoginIp` hep boş. Dolu değerlerin gerçek mi maskeli mi olduğunu bilmiyoruz.
- **Stack trace:** `/rest` ve `/api` altındaki bilinmeyen yolların, `/dataerasure` ve `/rest/order-history` yollarının hata sayfalarında var.
- **Ana sayfa başlıkları:** Kanaryadan yaptığımız çıkarım doğruymuş; tek fark tarih.
- **Düzeltme:** Alanları eksik kaydedilen yanıta sürüm alanı kontrolü de artık `pass` değil `inconclusive` diyor.

**Kontroller:** 855 test geçti.

---

## trust.py: yapı, kurallar hariç (2026-12-16)

**Ne yapıyor?** Kontrol sonuçlarını bulguya çevirecek yapı. Her durum (`Case`) bir kontrol + bir yoldur.

**Dört kural yeri (İdil yazacak):** gözlem güveni, bağlama göre etki, son durum, çözüm önerisi. Şu an boşlar ve çağrılınca `RuleMissingError` veriyorlar. Varsayılan bir karar yok: yazılmamış kural sessizce "low" diyemez.

**Anlatırken işe yarayacak noktalar**
- Her kural cevabıyla birlikte **gerekçesini** de döndürür. Gerekçeler bulgunun `rationale` alanında birleşir.
- Güven ile etki ayrı sorulardır: bir şeyi kesin görmüş olabiliriz ama önemsiz olabilir.
- Kural, aynı yoldaki diğer sorunları da görür (`other_issues`).
- Her durum yalnızca kendi yolunun kanıtını gösterir. Kanıtı olmayan yol hata verir.

`scan` komutuna henüz bağlı değil; kurallar yazılınca bağlanacak.

**Kontroller:** 866 test geçti, 1 test atlandı. Atlanan, İdil'in kural örneklerini bekleyen boş tablo.

---

## trust.py: kurallar uygulandı (2026-12-16)

**Ne yapıyor?** `docs/trust-rules.md` içindeki kuralları uygular. Her durum için sırayla güven, etki ve durum belirlenir; sonra aynı kök nedene ait durumlar tek bulguda birleşir. Her karar kural kimliğini ve gerekçesini taşır.

**Dosyalar**
- `trust.py`: kuralların uygulanması ve birleştirme.
- `trust_texts.py`: etki düzeyleri, gerekçeler, çözüm önerileri. Bir test bunları belgeyle karşılaştırır.
- `assessment.py`: biten bir taramanın kanıtını okur, önce hash zincirini doğrular. İstek göndermez.

**Anlatırken işe yarayacak noktalar**
- **En düşük güven kazanır (T-CONF-10).** Kayma en son uygulanır ve yalnızca üst sınır koyar; güveni yükseltmez.
- **Ana sayfa neden high?** `/` bir kez istenir, ama iki kanarya aynı gövdeyi ve aynı güvenlik başlıklarını döndürdü. Yani özellikler üç kez görüldü.
- **Kuralı olmayan durum** sessizce "low" olmaz, "no impact rule" listesine düşer.
- **Çerez adı sunucudan gelir**, bu yüzden kural seçimini etkileyemez; testi var.

**trial-2 sonucu:** 317 durum → 9 bulgu (2 high, 3 medium, 4 low), 1 önlenen yanlış alarm, 5 inconclusive; 84 durum uygulanamaz. Kuralsız durum yok.

**Sonradan eklenenler:** Kapanış kanaryaları tamamlanamazsa güven en fazla medium (T-CONF-11). Report-Only CSP "CSP yok" sayılır (T-IMP-41). Belgenin 9. bölümü, kodun kuralları nasıl okuduğunu 17 maddede açıklar; İdil'in incelemesini bekliyor.

**Kontroller:** 999 test geçti.

---

## Mesaj anahtarları ve iki dil (2026-12-16)

**Ne değişti?** Kod artık cümle üretmiyor; anahtar ve parametre üretiyor (`confidence.same_result` + `count: 3`). Cümleler `i18n/en.json` ve `i18n/tr.json` dosyalarında ve yalnızca HTML yazılırken seçiliyor.

**Asıl kazanç:** `trust.py` eskiden kuralı İngilizce cümledeki kelimelere bakarak seçiyordu. Bir cümleyi düzeltmek, hata vermeden kuralı değiştirebilirdi. Artık her kontrol sonucunun bir kodu var.

**Anlatırken işe yarayacak noktalar**
- Eksik çeviri boş metin değil, açık hata verir.
- Düzeyler (high/medium/low) çeviri dosyasında değil Python'da; çeviri bir kararı değiştiremez.
- Eski kanıt değişmedi. `checks/legacy.py`, trial-2'nin cümlelerini kodlara çevirir; tanımadığı cümlede durur.
- Türkçede parametreye ek gelmez, çünkü değer değişince ek yanlış olur.

**Kontroller:** 1026 test geçti. trial-2'nin 317 durumu değişiklikten önce donduruldu ve birebir aynı çıkıyor.

---

## Rapor modülü (2026-12-16)

**Ne yapıldı?** `ghostmap report <klasör>` biten bir taramanın kanıtından `reports/<ad>/` altına `report.json`, `report.en.html` ve `report.tr.html` yazar. İstek göndermez, kanıta dokunmaz. `scan` de sonunda aynısını yapar.

**Parçalar**
- `build.py`: kanıttan rapor modelini kurar. İçinde cümle yok; anahtar ve parametre var.
- `privacy.py`: yazmadan önce son kontrol. Sırra benzeyen bir şey görürse hiçbir dosya yazılmaz.
- `render.py`, `template.html.j2`, `style.css`: modeli seçilen dilde tek bir HTML dosyasına çevirir.
- `i18n/review.py`: bütün metinleri yan yana `docs/turkce-metinler.md` dosyasına döker.

**Anlatırken işe yarayacak noktalar**
- **Neden sessizce maskelemiyor?** Buraya bir sır ulaştıysa önceki katmanlardan birinde hata vardır. Maskelemek o hatayı gizlerdi.
- **HTML hiçbir şey yüklemez:** JavaScript yok, dış kaynak yok, bulunan adresler tıklanamaz. Sunucudan gelen metin kaçışlanır (escape); `<script>` içeren bir yol yalnızca yazı olarak görünür.
- **Rapor hatası taramayı bozmaz:** kanıt önce mühürlenir, rapor sonra yazılır.
- İlk gerçek raporu gizlilik kontrolü durdurdu: `access_token=` ile biten bir adres. Gerçek token değil, kodun çalışırken doldurduğu bir yer tutucuydu. Kontrole yalnızca bu yer tutucu tanıtıldı.

**Kontroller:** 1069 test geçti. Bir kopyada 19 koruma bilerek bozuldu; 18'i yakalanıyor, kalan birinin etkisi yok.

**Sonradan:** İdil raporu ve Türkçe metinleri inceledi, metinleri onayladı. "Taslaktır" notu kalktı; durum artık "drafted by AI, reviewed by İdil". Yazarlık bilgisi bilerek duruyor.

**2026-12-17:** İdil İngilizce metinleri de onayladı. `en.json` durumu: "rule texts: docs/trust-rules.md; other texts drafted by AI, reviewed by İdil". Kural metinleri zaten `trust-rules.md`'den geliyor ve orada onaylanmıştı.

---

## Doğruluk ölçümü: referans liste (2026-12-17)

**Ne yapıldı?** Kurulu Juice Shop 20.5.0'ın 118 challenge'ı, pasif gözlemle gösterilip gösterilemeyeceğine göre sınıflandırıldı. Liste İdil'in satır satır onayından sonra donduruldu: `docs/accuracy/reference.json`, SHA-256 `dc5e57e0…`. Değişirse kod onu reddeder ve bir test başarısız olur.

**Anlatırken işe yarayacak noktalar**
- **Neden dondurduk?** Sonuçları gördükten sonra listeyi değiştirmek ölçümü kendine göre ayarlamak olurdu.
- **Juice Shop kaynak kodu** yalnızca listeyi doğru çıkarmak için kullanıldı; GhostMap'te Juice Shop'a özel kural yok.
- **Elle doğrulama bir hata yakaladı:** İdil Score Board'da 18 kapalı challenge saydı, script 15 bulmuştu. Üç kayıt farklı girintiliydi. Script artık gerçek bir YAML ayrıştırıcısı kullanıyor.
- **Token Sale yolu** (`/tokensale-ico-ea`) iki küçük fonksiyon elle taklit edilerek hesaplandı; hiçbir JavaScript çalıştırılmadı.
- Sayıma giren 100 challenge'ın 9'u kapsam içi, 9'unun ilk adımı gözlemlenebilir; 18'i bu kurulumda kapalı ve sayılmaz.

**Kontroller:** 1088 test geçti.

---

## `ghostmap measure` (2026-12-17)

**Ne yapıldı?** Biten bir taramayı dondurulmuş referans listeyle karşılaştıran komut. İstek göndermez. `reports/<ad>/accuracy.json` ve doğruluk bölümü olan HTML raporu yazar. Bu bölüm yalnızca `measure` ile çıkar; cevap anahtarını yalnızca bu komut okur (D27).

**Anlatırken işe yarayacak noktalar**
- **Kaçırma nedeni elle yazılmaz, kanıttan okunur:** yol JS'te yok mu, bulundu ama istenmedi mi (hangi kuralla), istendi ama yanıt başarısız mı, yoksa yalnızca varsayılan yanıt mı geldi?
- **Kanarya istekleri sayılmaz;** bir istek ancak 200–399 arası ve varsayılan olmayan bir yanıtla sayılır.
- **Deneme çalıştırması resmî sayı veremez:** `--label official` bir deneme için reddedilir.
- **Testler bir hata yakaladı:** kaynak haritası gibi aday listesinde olmayan ama istenmiş bir yol "JavaScript'te bulunamadı" diye raporlanıyordu. Artık önce gerçekten istenip istenmediğine bakılıyor.

**trial-2 (geliştirme ölçümü):** 1 bulundu, 3 yalnızca saldırı yüzeyinde, 1 ilk adım, 5 kapsam içinde kaçırıldı, 90 tasarım gereği kapsam dışı, 18 sayılmadı. 7 bulgu bir challenge'a karşılık gelmiyor ve İdil'in kararını bekliyor.

**Kontroller:** 1118 test geçti; 15 bozmanın 15'i yakalanıyor.

**Sonradan (2026-12-17):** İdil "yanıtlandı" tanımını (200–399, varsayılan yanıt değil) onayladı; karar D27'ye gerekçesiyle yazıldı. İdil 7 bulgunun hepsini gerçek zayıflık olarak değerlendirdi (`docs/accuracy/verdicts-2026-12-16-trial-2.json`). Raporun Limitations bölümüne, kapsam dışı her sebep için iki dilde birer cümle eklendi; bu metinler İdil'in incelemesini bekliyor.

---

## Benzetilmiş naif tarayıcılar (2026-12-17, D28)

**Ne yapıldı?** `ghostmap measure --naive`, trial-2'nin kayıtlı yanıtları üzerinde iki "naif tarayıcı" benzetimi yapar; yeni istek göndermez. (a) güven katmanı ve kanarya olmadan her 200 yanıtını "var", her sorunu her yol için ayrı raporlar. (b) buna ek olarak kontrollerin "geçerli değil" dediği sonuçları da sorun sayar.

**Anlatırken işe yarayacak noktalar**
- **Neden iki varyant?** GhostMap'in bağlam bilgisinin bir kısmı Trust'ta değil, kontrollerin içindeki "geçerli değil" kurallarında. Yalnızca (a) bu değeri göstermezdi.
- **Döngüsel değil:** "Ana sayfayla aynı baytlar" ölçütü kanaryayı değil, ana sayfanın kendi özetini kullanır.
- **Aday, yanlış alarm değildir:** yalnızca İdil'in onayladığı adaylar yanlış alarm sayılır.
- **Kanarya yolları çıkarılır:** naif bir tarayıcı kanarya göndermez; trial-2'de kontrol sonuçlarında 4 kanarya yolu vardı.

**trial-2:** GhostMap 9, (a) 88, (b) 172 bulgu raporluyor. İdil 85 adayın hepsine karar verdi: (a)'da 1, (b)'de 58 yanlış alarm (`/main.js.map`, HTTP üzerinde HSTS, hassas alan içermeyen yanıtlarda önbellek). CSP alt yönergelerinin 27 satırı yanlış alarm değil, "CSP yok" bulgusunun tekrarı sayıldı. JSON yanıtlarda CSP ve çerçeve koruması satırları bilerek eklenmedi: gözlenmemiş sonuç üretmek olurdu; bu yüzden sayılar temkinli.

**Düzeltme (İdil):** Tablodaki GhostMap satırı yanlıştı ("7'nin 7'si"). GhostMap 9 bulgu raporladı: 7'si listede yok ve gerçek, 2'si challenge'larla eşleşti. Sayı artık kararlardan hesaplanıyor; bir karar eksikse "henüz bilinmiyor" yazıyor.

**Kontroller:** 1131 test geçti; 11 bozmanın 11'i yakalanıyor.

---

## Göreli bağlantılar: `H_href_relative` (2026-12-17, D29, D30)

**Ne yapıldı?** Extractor artık derlenmiş Angular şablonlarındaki `ftp/legal.md` gibi göreli bağlantıları da buluyor. Bunları tarayıcının yaptığı gibi ana sayfanın `<base href>` değerine göre tam yola çeviriyor. Collector bu değeri `collection.json`'a `base_href` olarak yazıyor.

**Anlatırken işe yarayacak noktalar**
- **Önce/sonra karşılaştırması bir hata yakaladı:** ilk sürüm `/matTooltip`'i de yol sandı. Angular'da `3` işaretinden sonraki dizeler değer değil, bağlanan özellik adı. Artık yalnızca gerçek "ad, değer" çiftindeki `href` alınıyor.
- **Hiçbir şey uydurulmuyor:** base başka bir siteyi gösteriyorsa göreli bağlantılar çözülmüyor; `mailto:`, `javascript:`, `{{` ve kök dışına çıkan `..` reddediliyor.
- **Yoklama ayrı bir onay:** yeni yollar RoE'deki onaylı listeye İdil onaylamadan girmez.
- **D29:** dizin listesindeki dosyalar hiçbir zaman istenmez ("veri çıkarma yok"). Raporun Limitations bölümünde de yazıyor.

**trial-2 (istek gönderilmeden):** 312 → 314 aday. Yeniler: `/ftp/legal.md` ve `/assets/public/images/deluxe/blankBoxes.png`.

**Kontroller:** 1172 test geçti; 15 bozmanın 15'i yakalanıyor.

**RoE (2026-12-17):** İdil `/ftp/legal.md`'yi onaylı yoklama listesine ekledi (35. istek): arayüzde herkese açık bağlantısı olan kullanım koşulları belgesi ve üst klasör kuralının çıkış noktası. `blankBoxes.png` onaylanmadı (statik görsel, bilgi değeri düşük); raporda `not_approved` görünecek. JS dosyalarının listesi değişmedi.

---

## Üst klasör: `D_parent_folder` (2026-12-17, D30)

**Ne yapıldı?** Onaylı bir dosya yolundan bir üst klasör türetiliyor: `/ftp/legal.md` → `/ftp/`. Yeni aday düşük güvenle (`low`) kaydediliyor; kaynağı, türetildiği dosyanın koddaki yeri.

**Anlatırken işe yarayacak noktalar**
- **Yalnızca onaylı dosyalardan:** İdil iki görseli bilerek onaylamadı; onlardan yol türetmek bu kararı dolanmak olurdu. Bu yüzden trial-2 dosyalarında yalnızca `/ftp/` türetiliyor.
- **Tek seviye, tahmin yok:** sorgulu, parametreli, dış ya da istemci yollarından ve kök dizinden türetme yok.
- **Türetmek istemek demek değil:** türetilen klasör de ancak kendi RoE onayından sonra istenir. Bir tarama testi bunu doğruluyor.

**Kontroller:** 1184 test geçti; 11 bozmanın 11'i yakalanıyor.

---

## Biçim etiketleri ve karartılmış satırlar (2026-12-17, D31, D32)

**Ne yapıldı?** Adı hassas görünen dolu bir JSON alanının değerine bellekte bir kez bakılıyor ve yalnızca sabit bir listeden bir etiket kaydediliyor (ör. `hex_hash_md5_like`, `jwt`, `email`). Değer, uzunluğu ya da herhangi bir parçası hiç kaydedilmiyor. Raporda her hassas alan bir satır: ad, her zaman aynı uzunlukta bir karartma çubuğu, dolu/boş ve etiket.

**Anlatırken işe yarayacak noktalar**
- **Neden istisna?** Etkiyi anlamak için kaba bir biçim gerekiyor: MD5'e benzeyen parolalar bcrypt'ten çok daha kötü. İstisna dar: yalnızca hassas adlı, dolu alanlar.
- **Karartma çubuğu uzunluk vermez:** her değer için aynı `████████`.
- **Kanıt testi:** bilinen değerlerle sentetik bir tarama yapılıyor; değerlerin hiçbiri ve parçaları kanıtta, JSON'da ya da HTML'de yok.
- **Trust kuralı İdil'in:** parola alanında MD5/SHA-1 benzeri değer "zayıf parola özeti" gözlemi olarak bulunuyor, ama etkiyi değiştirmiyor; kural `TODO(idil): rule`.
- **Eski kanıt:** trial-2'nin kontrol sonuçları mühürlü; satırlar yalnızca yeni taramalarda görünür.

**Kontroller:** 1231 test geçti; 22 bozmanın 22'si yakalanıyor.

---

## Dizin listesi kontrolü (2026-12-17, D33)

**Ne yapıldı?** GhostMap'in zaten aldığı bir HTML yanıtının dizin listesi olup olmadığına bakılıyor: başlık "Index of /x" ya da "listing directory /x" olmalı ve sayfada istenen klasörün altındaki öğelere bağlantı bulunmalı. Başlık tek başına yetmez.

**Anlatırken işe yarayacak noktalar**
- **Adlar görünür, içerik hiç istenmez (D29):** `coupons_2013.md.bak` gibi adlar raporda görünüyor, `sensitive_looking` olanlar işaretleniyor. Bir tarama testi listedeki dosyaların hiçbirinin istenmediğini doğruluyor.
- **Yalnızca sırrın kendisi maskelenir:** bir adın içinde JWT varsa yalnızca o kısım karartılıyor.
- **Trust kuralı İdil'in:** kural yazılana kadar sonuç "kuralı olmayan kontroller" bölümünde, adlarıyla birlikte görünüyor.

**Kontroller:** 1269 test geçti; 19 bozmanın 19'u yakalanıyor.

**D34 (2026-12-17):** `passwd` ve `pwd` artık hassas alan adı (D22 listesi); böylece zayıf parola özeti gözlemi bu alanlarda da çalışıyor. `measure`, yalnızca klasör girdilerinde `/ftp` ile `/ftp/`'yi aynı sayıyor; dosya yolları birebir karşılaştırılıyor. Tespit kodu değişmedi (D27).

**Trust kuralları: dizin listesi ve zayıf parola özeti (2026-12-17):** Dizin listesi orta etkili; listede hassas görünen en az bir ad varsa yüksek etkili (T-IMP-42/43). Her klasör ayrı bir bulgu (T-GRP-14). Gerekçede "dosya içerikleri bilerek istenmedi (D29)" notu yer alıyor. Zayıf parola özeti ayrı bir bulgu (T-GRP-13): güveni orta, çünkü yalnızca biçime dayanıyor (T-CONF-12); etkisi orta (T-IMP-44); durumu her zaman "potential". Raporda kullanıcı verisi bulgusuyla karşılıklı bağlantı veriyor. Çözüm metinleri T-REM-15 ve T-REM-16.

**D35 – trial-3 rapor düzeltmeleri (2026-12-17):** Ana yolu kanarya olan bulgularda artık "bilinmeyen herhangi bir /rest ya da /api yolu" yazıyor; yol listesinde gerçek yollar önce geliyor, kanaryalar "kanarya" etiketiyle sonra. Genel örneklerde "Örnek:" başlığı bir kez yazılıyor. Özet notu yalnızca MD5/SHA-1 biçimli parola alanlarında çıkıyor ve "Zayıf parola özeti" bulgusuna işaret ediyor. Türetilen klasörde kaynak satırı "türetildiği dosya: /ftp/legal.md (…)" biçiminde. Bu bilgi saklanan extraction kaydından okunduğu için eski taramalarda da çalışıyor.

**Kullanıcı verisi açıklaması ve trial-3 hükümleri (2026-12-17):** "Gerçek mi hash mi bilmez" cümlesi kaldırıldı. Biçim etiketi kaydedildiyse açıklama "yalnızca biçimlerini kaydeder… içeriklerini doğrulayamaz" diyor; kaydedilmediyse yalnızca "GhostMap değerleri saklamaz" diyor. Trial-3'te 8 listede olmayan bulgunun hepsi "real". Zayıf parola özeti hükmü bir insan hükmü: İdil kaynağı kendi container'ından okudu, araç çıktısı potential kalıyor. 90 naif adayın kararı trial-2 kategorilerinden geliyor.

**D11 (B), yönlendirme denetimi ve standart yollar (2026-12-17):** Koddaki her `/redirect?to=` biçimi artık yoklanabiliyor; değer uydurulmuyor, yönlendirme takip edilmiyor. Yeni `redirect.allowlist` denetimi, Location koddaki değerle birebir aynıysa sorun sayıyor; iki deneme farklıysa ya da biri başarısızsa sonuç "inconclusive". Bulgu her zaman potential, etkisi düşük, metninde "outdated" geçmiyor. Doğruluk bölümünde iki yeni not var: aynı gözlemden gelen ilk adımlar ve ölçümden sonra değişen D11 kuralı. Standart yollar (security.txt, CSAF, /metrics, robots.txt) koda sabit bir liste olarak yazıldı, RoE §7'de ayrı onaylanıyor. robots.txt'teki yollar yalnızca envantere giriyor, hiç istenmiyor.

**Trial-4 incelemesi (2026-12-18):** Yöntem belgesine göre "found" için zayıflığı gösteren bir bulgu gerekiyor. Yalnızca yanıt alınmış bir istek ise saldırı yüzeyinde görünmek, yani "found_in_inventory" demek. Security Policy, Exposed Metrics ve Outdated Allowlist bu yüzden found_in_inventory'ye geçti; found sayısı 4'ten 1'e indi. Referans listesi değişmedi. Yalnızca potential bulgularla gösterilen bir görev artık "found (as potential; …)" diye işaretleniyor. Naif karşılaştırmada potential bulgular da "GhostMap raporladı" sayılıyor (D28 değişikliği). Redirect bulgusu Outdated Allowlist'e elle bağlanmadı; bunun yerine hüküm dosyası doğruluk bölümüne sabit bir not ekliyor ve not hiçbir sayıyı değiştirmiyor.

**Deobfuscation ertelendi (2026-12-18, D37):** Token Sale rotasını çözmek ya aritmetik bir yorumlayıcı (gizli bir JS motoru) ya da bu göreve özel kurallar gerektiriyordu. İkisi de ilkelere aykırı olduğu için iş backlog'a alındı. Raporun Limitations bölümü, çalışma anında kurulan rotaların çözülmediğini söylüyor. Görevin adı yalnızca doğruluk bölümünde geçiyor, çünkü düz rapor referans listesini bilmemeli (D27).

**Resmi tarama (2026-12-18, D38):** Resmi sonuçlar trial-4 ile aynı; yalnızca rastgele canary yolu ve üçüncü deneme sayısı farklı. Ağın durumu mühürlü kanıtta yok, çünkü GhostMap rotaları yalnızca başlangıçta denetliyor. Bu yüzden İdil'in kaydettiği gerçekler, IPv6 tablosunun sonradan kontrol edilmediği de dahil, hüküm dosyasında sabit metinler olarak duruyor. Ölçülmüş raporda bunlar "Çalışma koşulları" başlığıyla gösteriliyor.

**Skor tablosu düzeltmesi (2026-12-18, D38):** Container'ı yeniden başlatmak Juice Shop'un skor tablosunu sıfırlamıyor; kanıt bunu gösterdi. RoE'deki yanlış cümle düzeltildi, aynı bilgi resmi raporun çalışma koşullarına eklendi. Bulgular ve doğruluk sonuçları bundan etkilenmiyor. Sonraki taramalarda container yeniden oluşturulacak.

**README (2026-12-18):** İdil'in taslağındaki komutlar temiz bir klonda denendi, sayılar resmi taramadan alındı, karşılaştırma kartı resmi sayılarla yeniden üretildi. Üç iddia düzeltildi: /ftp/ listesi bir göreve eşleşiyor (listede olmayan bir bulgu değil), "tuzsuz" bilgisi biçimden çıkarılamaz, doğruluk notları yalnızca ölçüm yapılmış raporlarda var. Blockchain Hype rotasının aritmetikle kurulduğu, resmi taramadaki hash'le aynı olan main.js kopyasında elle doğrulandı. CONTRIBUTORS.md eklendi.

**Yayın öncesi (2026-12-18):** Geçmişin tamamı ve çalışma ağacı tarandı: gerçek bir sır ya da kişisel veri bulunmadı, bulunan her şey testlerdeki sahte veriydi. Lisans MIT olarak eklendi. `research/` altındaki her şey artık varsayılan olarak dışarıda kalıyor; yalnızca `research/js-analysis.md` takip ediliyor. Belgelerdeki ev dizini yolları `~/` biçimine çevrildi.

**Ağ kurulumu (2026-12-18, D38):** Rehber köprü ağ kullanılmamasını öneriyor; Kali sanal makinesi SSH için köprü ağdaydı. Bu sapma gizlenmedi: raporun çalışma koşullarına iki sabit metin eklendi. Biri köprü ağı, diğeri Juice Shop'un yalnızca 127.0.0.1:3000'e bağlı olduğunu ve host tarayıcısından erişilemediğinin kurulumda doğrulandığını söylüyor.

**Teslim eksikleri (2026-12-18):** Resmi kanıt bayt bayt aynı biçimde `evidence/official/` altına kondu ve oradan `verify` ile doğrulanabiliyor; `.gitattributes`, satır sonu dönüşümünün hash'leri bozmasını engelliyor. Önce tam bir hassas veri taraması yapıldı: e-posta, token, çerez ya da ev ağı IP'si yok. Yanıtların bayt boyutları kalıyor, çünkü bunlar herkese açık yanıtların boyutu. Rehberdeki R1–R6 için bir gereksinim matrisi, R4'ün dört durumunu tek tek gösteren bir test çıktısı, README'de digest ile sabitlenmiş Juice Shop imajı, ortam notu, "Kendin doğrula" ve "Kaynaklar" bölümleri eklendi. CONTRIBUTORS rehberin modül biçimine çevrildi. İdil'in yazdığı PDF teknik rapor (İngilizce ve Türkçe) docs/ altına eklendi; bulgu tablosu ve sayıları resmi raporla karşılaştırıldı, PDF'i yalnızca İdil düzeltiyor.
