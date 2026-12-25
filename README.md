# Cisco Ping Teşhis Aracı

Packet Tracer'daki başarısız ping testlerini, kullanıcının sağladığı ping
çıktısı ve router/switch CLI `show` çıktılarından hareketle inceleyen Windows
masaüstü uygulaması.

Uygulama Packet Tracer'a bağlanmaz, cihazlarda komut çalıştırmaz ve `.pkt`
dosyasını çözümlemez. Yapılandırma/topoloji hakkında yalnızca uygulamaya
verilen CLI kanıtlarına dayanır. Önerilen komutları uygulamadan önce Packet
Tracer topolojinle doğrula.

## Kullanım

Masaüstü kısayolu **Cisco Config Toolkit** üzerinden başlat. Kaynak alanına
ping'i başlatan router adını ya da PC'nin IPv4 adresini, hedef alanına ping
atılan cihazın IPv4 adresini gir. Ping komutu ve sonucunu metin kutusuna
yapıştır.

Her ilgili router/switch için aşağıdaki çıktıları alıp uygulamaya ekle:

```text
show ip interface brief
show ip route
show ip ospf neighbor
```

Komut uygulanabilir değilse (ör. OSPF kullanmıyorsan) o çıktıyı eklemen
gerekmez. CLI çıktısını uygulamanın metin alanına yapıştırıp cihaz adını ve
komutu seçerek **Çıktıyı ekle** düğmesine basabilir veya etiketli metin
dosyalarını yükleyebilirsin. Aynı cihaz/komut için yeni çıktı eklersen eskisi
yerine geçer.

Metin dosyası biçimi:

```text
# DEVICE: R1
# COMMAND: show ip route
C    10.0.12.0/30 is directly connected, GigabitEthernet0/1
O    192.168.20.0/24 [110/2] via 10.0.12.2, 00:00:12, GigabitEthernet0/1
```

Dosyayı `R1__show_ip_route.txt` olarak adlandırmak da metadata başlıkları
yerine kullanılabilir. Tam `show running-config` çıktısı `R1.txt` gibi bir
dosyadan da okunabilir; ancak cihaz adı `Router`/`Switch` olarak kalmışsa
dosya adı cihazı belirler.

Ardından **Teşhis Et** düğmesine bas. Bulguyu seçince kanıt/açıklama ve
denenebilecek komutlar görünür. Packet Tracer'da düzeltme yaptıktan sonra
güncel CLI çıktısını ekleyip yeniden teşhis et; önceki sonuca göre bulgunun
durumu değişir.

## Teşhis kapsamı

- Cisco ping `Success rate`, `!!!!!`, timeout/unreachable ve Windows ping
  kayıp oranı satırlarını değerlendirir.
- `show ip route` çıktısını IPv4 hedefi için en uzun prefix eşleşmesiyle
  inceler; rota yoksa, komşu cihaz çıktısında hedef ağ ve ortak next-hop
  subnet'i bulunabilirse aday statik rota komutu gösterir.
- `show ip interface brief` içinde up/up olmayan arayüzleri işaretler ve
  administratively down arayüzler için `no shutdown` önerir.
- `show ip ospf neighbor` çıktısında FULL olmayan komşuları işaretler ve
  incelenmesi gereken OSPF komutlarını listeler.
- CLI kanıtı eksikse eksik `show` komutlarını ister; yetersiz kanıtı kesin
  hata gibi sunmamaya çalışır.

Statik rota bir öneridir; next-hop, yönlendirme tasarımı ve dönüş yolu
doğrulanmadan uygulama. Sadece ping sonucu, yapılandırma hatasının kesin
nedenini belirlemeye yetmez. ACL, VLAN, PC varsayılan ağ geçidi, uzak cihazın
dönüş rotası ve fiziksel bağlantı gibi ek kontroller gerekebilir.

## CLI çıktısını dosyaya kaydetme

Packet Tracer cihazında **CLI** sekmesine geç. `--More--` görürsen Space ile
çıktının sonuna ilerle. `show ip route`, `show ip interface brief` veya
`show ip ospf neighbor` komutunu çalıştır; komut satırıyla birlikte çıktıyı
kopyala, Not Defteri'ne yapıştır ve `.txt` olarak kaydet. Çıktıda parolalar
bulunuyorsa paylaşmadan önce temizle.

## Windows EXE oluşturma

Python 3.10+ ve VS Code PowerShell terminaliyle:

```powershell
python -m pip install -r requirements-build.txt
.\build_windows.ps1
.\install_windows.ps1
```

Üretilen EXE `dist\CiscoConfigToolkit.exe` konumuna gelir; kurulum betiği
`%LOCALAPPDATA%\Programs\CiscoConfigToolkit` içine kopyalar ve masaüstü
kısayolu oluşturur. PyInstaller derlemesi Python içermeyen tek EXE üretir.
İmzalanmamış EXE'lerde Windows SmartScreen uyarısı çıkabilir.

## Testler

```powershell
python -m unittest discover -s tests -v
```
