# BIMI Manager – cPanel önizleme paketi

## İçerik
- cPanel Jupiter teması için `install.json` kaydı
- Email kategorisine eklenen BIMI Manager bağlantısı
- cPanel LiveAPI kullanan PHP arayüzü
- DMARC ve mevcut BIMI TXT kaydı kontrolü
- İsteğe bağlı BIMI TXT kaydı ekleme
- Kurulum ve kaldırma betikleri

## Kurulum (önce test hesabında)
1. ZIP dosyasını sunucuda örneğin `/root/bimi-manager-preview/` dizinine çıkarın.
2. SSH ile root olarak dizine girin.
3. `bash install.sh` çalıştırın.
4. cPanel hesabına girip Email bölümünü yenileyin.

## Kaldırma
Aynı dizinde root olarak `bash uninstall.sh` çalıştırın. Kaldırıcı DNS kayıtlarını silmez.

## Önizleme sürümünün sınırları
- SVG dosyasını yüklemez; kullanıcıdan önceden yüklenmiş HTTPS SVG URL'si ister.
- SVG Tiny-PS teknik uygunluğunu doğrulamaz.
- VMC/CMC sertifika edinimi veya doğrulaması yapmaz.
- DNS kaydını cPanel'in yerel DNS bölgesine ekler. Alan adının yetkili DNS'i harici bir sağlayıcıdaysa, kayıt o sağlayıcıda ayrıca oluşturulmalıdır.
- DNS ekleme işlemi cPanel API 2 `ZoneEdit::add_zone_record` çağrısını kullanır. cPanel dokümanında bu işlev için eşdeğer UAPI fonksiyonu bulunmadığı belirtilir; API 2 genel olarak deprecated durumundadır.
- Kurulumdan önce test sunucusu veya test cPanel hesabında denenmelidir. Üretim sunucusuna doğrudan kurmadan önce PHP/cPanel sürümünüzle uyumluluğu kontrol edin.

## Güvenlik ve davranış
- Eklenti sadece oturum açmış cPanel kullanıcısının LiveAPI bağlamında çalışır.
- Alan adı listesi mevcut cPanel hesabının `DomainInfo::list_domains` yanıtından alınır.
- SPF, DKIM ve DMARC kayıtlarını değiştirmez; DMARC politikasını otomatik yükseltmez.
- Bir BIMI TXT kaydı DNS sorgusunda zaten bulunuyorsa ikinci kayıt eklemeyi engeller.
