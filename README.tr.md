<p align="center">
  <img src="docs/assets/banner.tr.svg" alt="GhostMap: gizli rotalardan güvenilir bulgulara" width="100%">
</p>

<p align="center">
  <a href="README.md">English</a> · <b>Türkçe</b>
</p>

<p align="center">
  <i>Daha az şey raporlayan, ama yalnızca kanıtlayabildiğini raporlayan bir web güvenliği değerlendirme aracı.</i>
</p>

---

## 👻 Boo ile tanış

Çoğu tarayıcı bağırır. Boo fısıldar, o da yalnızca emin olduğunda.

GhostMap bir web uygulamasının kendi JavaScript kodunu okur, kimsenin göstermediği rotaları bulur, her birini nazikçe yoklar ve her sonucu yazmadan önce ona ne kadar güvenileceğine karar verir. Amaç *daha çok* bulgu değil. Amaç **güvenebileceğin** bulgular.

> [!NOTE]
> GhostMap, **Operation Phantom, Challenge 001** için geliştirildi. Tek hedefi `http://127.0.0.1:3000` adresindeki yerel bir [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) kopyası. Başka her adresi reddeder.

## 🔥 Sorun: tost yapınca öten duman dedektörü

Her tost yaptığında öten bir duman dedektörü düşün. İlk hafta her seferinde mutfağa koşarsın. İkinci hafta pilini çıkarırsın. Sonra bir gün gerçekten yangın çıkar.

**Naif bir tarayıcı** bu dedektör gibi çalışır. İstek gönderir, sorun *gibi görünen* bir şey görür ve raporlar. Şunları sormaz:

- *Bu burada gerçekten bir sorun mu?* Düz HTTP ile sunulan bir sitede HSTS başlığının eksik olması hiçbir şey ifade etmez, çünkü tarayıcılar orada HSTS'yi zaten yok sayar.
- *Bu aynı sorun mu?* Eksik tek bir güvenlik politikası 30 sayfada 30 ayrı uyarı olarak görünebilir.
- *Bu sayfa gerçekten var mı?* Pek çok uygulama bilinmeyen **her** yola aynı sayfayla cevap verir. Naif tarayıcı 50 gizli dosya bulduğunu sanır. Oysa aynı sayfayı 50 kez bulmuştur.

Sonuç, insanların okumayı bıraktığı uzun bir listedir. **GhostMap'in görevi, pilini çıkarmayacağın dedektör olmak.**

<p align="center">
  <img src="docs/assets/comparison.tr.svg" alt="Naif tarayıcı 219 uyarı verdi, 72'si yanlış alarm çıktı. GhostMap 13 sonuç raporladı: 11 bulgu ve 2 olası bulgu, hiç yanlış alarm yok." width="100%">
</p>

Aynı uygulamada, aynı resmi taramada naif tarayıcı **219** uyarı verdi ve insan incelemesi bunların **72**'sinin yanlış alarm olduğunu gösterdi; geri kalanların çoğu aynı sorunu birçok yolda tekrarlıyor. GhostMap **13** sonuç raporladı ve **hiçbiri** yanlış alarm değildi. Naif tarayıcılar GhostMap'in kendi gözlemlerinden kurulmuş *simülasyonlardır*, bu yüzden karşılaştırma adildir: aynı veri, farklı muhakeme.

## 🗺️ Nasıl çalışır?

<p align="center">
  <img src="docs/assets/pipeline.tr.svg" alt="Yedi adım: Topla, Çıkar, Yokla, Denetle, Güven, Kanıt, Rapor" width="100%">
</p>

| Adım | Ne olur? |
|---|---|
| **1. Topla** | Uygulamanın kendi JavaScript dosyalarını indirir; tarayıcının aldığı dosyaların aynısını. |
| **2. Çıkar** | Kodu okur (asla çalıştırmaz); rotaları, API yollarını ve bağlantıları bulur. Her birine bir kategori ve güven düzeyi verir. |
| **3. Yokla** | `GET` ya da `HEAD` isteği gönderir, **yalnızca** bir insanın önceden onayladığı yollara. |
| **4. Denetle** | Güvenlik başlıklarına, CSP'ye, çerezlere, CORS'a, bilgi sızıntısına ve dizin listelerine bakar. |
| **5. Güven** | Her sonucun gerçekte ne olduğuna karar verir: bulgu, olası bulgu, yanlış alarm, geçti ya da "yeterli veri yok". Tekrarlar, yer listesiyle birlikte tek bir bulguya dönüşür. |
| **6. Kanıt** | Her gözlemi hash zincirli bir kayda yazar. Tek bir satır değişirse doğrulama başarısız olur. |
| **7. Rapor** | İngilizce ve Türkçe okunabilir bir rapor, ayrıca dilden bağımsız bir JSON yazar. |

### "Kanaryalar": aslında var olmayan sayfaları yakalamak

GhostMap yoklamaya başlamadan önce var olamayacak birkaç yolu, örneğin rastgele adları ister. Bunlara **kanarya** diyoruz. Uygulama bunlara normal görünen bir sayfayla cevap verirse, GhostMap o sayfanın neye benzediğini hatırlar. Sonradan aynı görünen her "keşif", gerçek bir gizli dosya değil, uygulamanın varsayılan cevabı olarak tanınır. Kanaryalar taramanın sonunda tekrar sorulur; böylece uygulamanın davranışı tarama sırasında değişirse GhostMap bunu da fark eder.

## 🛡️ Güven: GhostMap nasıl karar verir?

Her sonuç **iki ayrı eksende** değerlendirilir:

- **Gözlem güveni:** Gördüğümüzü sandığımız şeyi gerçekten gördüğümüzden ne kadar eminiz? Tekrarlanan isteklerde aynı kalan bir özellik yüksek güven kazanır.
- **Etki:** Gerçekse, *bu bağlamda* ne kadar önemli?

Ardından her sonuç tek bir durum alır:

| Durum | Anlamı |
|---|---|
| **Bulgu** | Kanıtla gösterilmiş. |
| **Olası bulgu** | Gerçek bir şey görüldü, ama araç bunun bir sorun olduğunu kanıtlayamıyor. Kararı insan verir. |
| **Yanlış alarm** | Sorun gibi görünüyordu, ama kanıt bunu çürütüyor. GhostMap bunları gösterir, böylece neyi elediğini görebilirsin. |
| **Geçti** | Denetlendi, sorun yok. |
| **Belirsiz** | Karar vermek için yeterince kararlı veri yok. |
| **Uygulanamaz** | Bu denetim burada geçerli değil. |

Kurallara iki ilke yön veriyor:

1. **Güven kararlılıktan gelir.** Bir özellik istekler arasında değişiyorsa GhostMap ona güvenmez.
2. **Eksik veri bir sorunu gizleyebilir, ama görülmüş bir sorunu silemez.** Başarısız bir istek, görülmüş bir sorunu asla "geçti"ye çevirmez.

Kuralların tamamı, her kuralı kimin verdiğiyle birlikte [`docs/trust-rules.md`](docs/trust-rules.md) dosyasında.

> [!TIP]
> **"Olası bulgu" neden bir zayıflık değil, bir özellik?** GhostMap, bir API yanıtındaki parola değerlerinin MD5 özetine *benzediğini* gördü. 32 karakterlik bir hex dizisi tek başına MD5 olduğunu kanıtlayamaz, bu yüzden GhostMap "olası" dedi. Sonra bir insan kontrol edip bunu doğruladı. Araç abartmadı, insan da izleyeceği net bir ipucu buldu.

## 🔒 Önce güvenlik

GhostMap, yanlışlıkla çalıştırıldığında bile güvenli olacak şekilde yapıldı. Bu kurallar kodun içinde ve testlerle denetleniyor:

- **Tek hedef:** `127.0.0.1:3000` ve `localhost:3000`. `127.1`, `[::1]`, `kullanici@host` gibi hileler ya da başka sunuculara yönlendirmeler reddedilir.
- **Salt okuma:** yalnızca `GET` ve `HEAD`. Payload yok, giriş denemesi yok, parola tahmini yok.
- **Yalnızca onaylı yollar:** her yoklama, bir insanın onayladığı bir listede olmalı; liste de geldiği JavaScript dosyalarının SHA-256 özetlerine bağlı.
- **Nazik:** istek bütçesi (150), istekler arasında bekleme, zaman aşımları, yanıt boyutu sınırı, yönlendirmeleri otomatik takip etmeme.
- **Gizli değerler gizli kalır:** hassas değerler karartılır (`████████`), ama GhostMap orada *olduklarını* ve *biçimlerini* yine gösterir (örneğin "e-posta" ya da "MD5 benzeri hash"). Değerler ve uzunlukları asla saklanmaz.
- **Dosyaların adı söylenir, kendileri açılmaz:** bir dizin listesinde GhostMap dosya adlarını gösterir ve hassas görünenleri işaretler. Hiçbirini indirmez.

Kullanım kurallarının tamamı [`docs/rules-of-engagement.md`](docs/rules-of-engagement.md) dosyasında.

## 🚀 Hızlı başlangıç

```bash
# 1. Juice Shop 20.5.0'ı yalnızca bu makineden erişilebilir şekilde başlat
#    (referans listesinin ve resmi taramanın kullandığı imaj, digest ile sabitlendi)
docker run -d --name juice-shop -p 127.0.0.1:3000:3000 \
  bkimminich/juice-shop@sha256:4ad6595d7d2163136f8e54aaf6a38dea37aa1d470f46cd4da1160e659f6ccccd

# 2. GhostMap'i kur (Python 3.11 veya üstü; kilit dosyası Python 3.14 ile oluşturuldu)
python3 -m venv .venv
.venv/bin/pip install -r requirements.lock
.venv/bin/pip install --no-deps -e .
.venv/bin/pytest -q

# 3. Tara, doğrula, raporla
.venv/bin/ghostmap scan --name trial          # "Evidence:" ve "Head hash:" satırlarını yazar
.venv/bin/ghostmap verify evidence/raw/<tarih>-trial --expected-head <head hash>
.venv/bin/ghostmap report evidence/raw/<tarih>-trial --expected-head <head hash> --lang both

# İsteğe bağlı: dondurulmuş referans listesiyle ve simüle edilmiş naif tarayıcılarla ölçüm
.venv/bin/ghostmap measure evidence/raw/<tarih>-trial --label development --expected-head <head hash> --naive
```

`scan`'in yazdığı head hash'i kanıt klasörünün dışında sakla: `verify`, yeniden yazılmış bir zinciri ancak onunla fark
eder. `scan` raporları zaten sonunda yazar; `report` onları mühürlü kanıttan yeniden üretir ve hiçbir şey göndermez.
`--lang` değeri `en`, `tr` ya da `both` olabilir.

Raporlar `reports/<tarama>/` altında oluşur: `report.en.html`, `report.tr.html` ve `report.json`.

**Resmi taramadaki Juice Shop imajı:** sürüm 20.5.0, revision `9fdb1f8`, imaj kimliği
`sha256:e8d7ef6672b46f8df3b8f559ec79600f2c2fa29d5b1f20d131f7737356ca907f`, depo digest'i
`bkimminich/juice-shop@sha256:4ad6595d7d2163136f8e54aaf6a38dea37aa1d470f46cd4da1160e659f6ccccd` (`docker image inspect` çıktısından).

### Resmi taramanın ortamı

Resmi tarama, ağ bağdaştırıcısı SSH ile erişilebilsin diye ev ağına **köprü** modunda bağlı bir Kali Linux sanal
makinesinde yapıldı. Challenge rehberi köprü ağ kullanılmamasını öneriyor; bu bir sapma ve hem burada hem raporun çalışma
koşullarında yazıyor. Riski sınırlayanlar: Juice Shop yalnızca `127.0.0.1:3000`'de yayınlandı (`-p 127.0.0.1:3000:3000`)
ve host makinenin tarayıcısından erişilemediği kurulum sırasında (2026-12-15) doğrulandı, 2026-12-18'de yeniden kontrol edildi; resmi tarama varsayılan
rotalar kaldırılarak yapıldı (`--official`, varsayılan rota varken başlamayı reddediyor).

## 🔍 Kendin doğrula

Resmi taramanın mühürlü kanıtı ve raporları repoda, [`evidence/official/`](evidence/official/) altında. Doğrulamak hiçbir
istek göndermez:

```bash
.venv/bin/ghostmap verify evidence/official/2026-12-18-official \
  --expected-head 4864738c40051236c2e775f973fd3d78448a8c2ffa5f5ac57283767855a4902b
# Result: valid, Records: 485

# Raporları aynı kanıttan yeniden üret (reports/2026-12-18-official/ altına yazılır)
.venv/bin/ghostmap report evidence/official/2026-12-18-official --lang both
```

Head hash ayrıca tarama günü `09559ca` commit'inde eklenen
[`evidence/heads/2026-12-18-official.json`](evidence/heads/2026-12-18-official.json) dosyasında. Commit'lenen raporlar
[`evidence/official/reports/2026-12-18-official/`](evidence/official/reports/2026-12-18-official/) altında.

## 📏 Ne kadar doğru?

GhostMap, Juice Shop'un 118 challenge'ından oluşan **dondurulmuş bir referans listesiyle** ölçüldü (`docs/accuracy/reference.json`, SHA-256 `dc5e57e0…abd4`). Liste ölçümden **önce** yazıldı ve özeti alındı; sayıları güzel göstermek için asla değiştirilmez. Tespit kodu bu listeyi hiç okumaz.

**"Gördüm" ile "kanıtladım" aynı şey değil.** Bir ev güvenliği denetimi düşün:

- **Envanterde bulundu:** *"Arka bahçede bir kapı var."* GhostMap yolun var olduğunu gördü ve haritasına ekledi, ama bir bulgu üretmedi. Yine de değerli, çünkü belki kimse o kapının orada olduğunu bilmiyordu.
- **İlk adım:** *"Kapıya giden yol bu."* Örneğin `/ftp/` listesi bir yedek dosyanın adını gösteriyor. Challenge'ı çözmek o dosyayı indirmeyi gerektiriyor, GhostMap ise dosyaları hiç açmıyor.
- **Bulundu:** *"Arka kapı kilitsiz."* GhostMap yeri bulmakla kalmadı, zayıflığı gösteren bir bulgu da raporladı.

Bu ayrım önemli: her kapıyı kilitsiz kapı sayan bir araç, sayılarını olduğundan iyi gösterir. `security.txt` bulmanın *bulundu* değil *envanter* sayılmasının sebebi de bu: bir güvenlik politikasına sahip olmak zayıflık değil, iyi bir uygulama.

Challenge'ların çoğu, GhostMap'in bilerek yapmadığı işler gerektiriyor; örneğin giriş yapmak ya da payload göndermek. Bu yüzden *kapsam dışı* sayılıyorlar. Resmi taramada (`2026-12-18-official`, internet rotası kaldırılmışken):

| Sonuç | Sayı |
|---|---|
| Ortaya çıkarılan kapsam içi challenge | **9'da 8** |
| Bulgu olarak bulunan | 1 |
| Rota envanterinde bulunan (yol cevap verdi, bulgu gerekmiyor) | 6 |
| İlk adımı gösterilen (kapsam dışı challenge'lar dahil) | 8 |
| Kaçırılan | 1 (Blockchain Hype: rotası çalışma anında aritmetikle oluşturuluyor, GhostMap ise hedefin kodunu asla çalıştırmıyor) |

GhostMap ayrıca **listede olmayan 10 gerçek zayıflık** da raporladı; her biri bir insan hükmüyle doğrulandı. Örneğin herkese açık bir yapılandırma uç noktasındaki güvenlik soruları, MD5'e benzeyen parola değerleri ve hâlâ dış hedefleri kabul eden bir yönlendirme izin listesi.

**Dürüstlük notları.** "İlk adımların" altısı tek bir gözlemden geliyor: `/ftp/` dizin listesi. Bir kural (D11, yönlendirme varyantları) bir geliştirme ölçümünden sonra değiştirildi; referans listesi değiştirilmedi. İki not da ölçüm yapılmış her raporda yazıyor. Ayrıntılar: [`docs/accuracy.md`](docs/accuracy.md).

## 🚧 Sınırlar

- GhostMap yalnızca **anonim bir ziyaretçinin** ulaşabildiği yerleri görür. Giriş gerektiren her şey görüş alanı dışında.
- JavaScript'i **statik** olarak okur. Çalışma anında oluşturulan ya da bilerek gizlenmiş rotalar kaçabilir.
- Asla değer uydurmaz. Bir test uydurulmuş bir girdi gerektiriyorsa GhostMap o testi yapmaz.
- Naif tarayıcıları dürüst *simülasyonlardır*, gerçek üçüncü taraf araçlar değildir.
- GhostMap henüz JavaScript'in kendi içindeki riskli kalıplara, örneğin localStorage'da tutulan token'lara bakmıyor ([backlog](docs/backlog.md)).

## 📚 Proje belgeleri

| Belge | İçinde ne var? |
|---|---|
| [`docs/GhostMap-technical-report.tr.pdf`](docs/GhostMap-technical-report.tr.pdf) | Teknik rapor (PDF, Türkçe) |
| [`docs/GhostMap-technical-report.en.pdf`](docs/GhostMap-technical-report.en.pdf) | Teknik rapor (PDF, İngilizce) |
| [`docs/decisions.md`](docs/decisions.md) | Her tasarım kararı, gerekçesiyle |
| [`docs/trust-rules.md`](docs/trust-rules.md) | Güven kuralları ve onları kimin verdiği |
| [`docs/rules-of-engagement.md`](docs/rules-of-engagement.md) | GhostMap'in ne yapabileceği, ne yapamayacağı |
| [`docs/accuracy.md`](docs/accuracy.md) | Doğruluğun nasıl ölçüldüğü |
| [`docs/backlog.md`](docs/backlog.md) | Planlanan ya da ertelenen işler ve nedenleri |
| [`docs/requirements-matrix.md`](docs/requirements-matrix.md) | Rehberdeki R1–R6 gereksinimleri ve GhostMap'te karşılandıkları yer (İngilizce) |
| [`docs/evidence/test-output.txt`](docs/evidence/test-output.txt) | Kaydedilmiş test çıktısı ve istenen dört durumun testleri |
| [`AI_USAGE.md`](AI_USAGE.md) | Yapay zekâ asistanlarının nasıl kullanıldığı |
| [`CONTRIBUTORS.md`](CONTRIBUTORS.md) | Kim ne yaptı |

## 🤖 Yapay zekâ kullanımı hakkında

GhostMap'i İdil Korkut, yapay zekâ asistanlarının yardımıyla geliştirdi. Tasarım kararları, güven düzeyleri ve son inceleme ona ait; yapay zekâ kod, test ve metin taslaklarında yardım etti. Her kural, onu kimin verdiğini gösteriyor. Ayrıntılar [`AI_USAGE.md`](AI_USAGE.md) dosyasında.

## 📖 Kaynaklar ve teşekkür

**Python kütüphaneleri.** `pyproject.toml` içinde sabitlendi; dolaylı bağımlılıklarla tam liste `requirements.lock` içinde.

| Kütüphane | Ne için | Lisans |
|---|---|---|
| [httpx](https://www.python-httpx.org/) 0.28.1 | HTTP istemcisi | BSD-3-Clause |
| [pydantic](https://docs.pydantic.dev/) 2.13.5 | veri modeli | MIT |
| [Typer](https://typer.tiangolo.com/) 0.29.3 | komut satırı | MIT |
| [Jinja2](https://jinja.palletsprojects.com/) 3.1.6 | HTML raporlar | BSD-3-Clause |
| [pytest](https://pytest.org/) 9.1.1 | testler | MIT |
| [respx](https://lundberg.github.io/respx/) 0.23.1 | testlerde taklit HTTP | BSD-3-Clause |

**Hedef.** [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) 20.5.0; Björn Kimminich ve OWASP Juice Shop
katkıcıları, MIT Lisansı. GhostMap Juice Shop kodu içermiyor; `research/js-analysis.md` içindeki kısa alıntılar atıflarını
koruyor.

**Kontrollerin dayandığı standartlar.**

- [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116): `security.txt`
- [RFC 9309](https://www.rfc-editor.org/rfc/rfc9309): Robots Exclusion Protocol (`robots.txt`)
- [RFC 8615](https://www.rfc-editor.org/rfc/rfc8615): iyi bilinen URI'ler (`/.well-known/`)
- [OASIS CSAF 2.0](https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html): sağlayıcı meta verisi
- [W3C Content Security Policy Level 3](https://www.w3.org/TR/CSP3/)
- [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797): HTTP Strict Transport Security (HSTS)
- [RFC 6265](https://www.rfc-editor.org/rfc/rfc6265): HTTP çerezleri
- [RFC 7034](https://www.rfc-editor.org/rfc/rfc7034): `X-Frame-Options`
- [WHATWG Fetch](https://fetch.spec.whatwg.org/): CORS ve `X-Content-Type-Options`
- [W3C Referrer Policy](https://www.w3.org/TR/referrer-policy/)
- [W3C Permissions Policy](https://www.w3.org/TR/permissions-policy/)

**Yapay zekâ yardımı.** Claude (Anthropic); bkz. [Yapay zekâ kullanımı hakkında](#-yapay-zekâ-kullanımı-hakkında) ve
[`AI_USAGE.md`](AI_USAGE.md).

## ⚖️ Etik

GhostMap'i yalnızca sahibi olduğun ya da test etmen için açıkça izin verilen sistemlerde kullan. Yerel bir eğitim hedefi için yapıldı; kapsam koruması onu orada tutmak için var.

## 📄 Lisans

GhostMap [MIT Lisansı](LICENSE) ile yayımlanıyor. [`research/js-analysis.md`](research/js-analysis.md) içindeki kısa
OWASP Juice Shop alıntıları kendi MIT atıflarını koruyor.

<p align="center">
  <sub>Özenle yapıldı. Boo selam söylüyor. 👻</sub>
</p>
