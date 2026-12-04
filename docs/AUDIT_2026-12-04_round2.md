# PromptSafe denetim raporu, 2. tur (2026-12-04)

İlk turun bulguları (`docs/AUDIT_2026-12-04.md`) `fix/audit-2026-12` dalında düzeltildi (PR #47, v0.15.0).
Bu tur o dalın üzerinde yapıldı.

**Varsayılan yük:** tek kişi, tek tarayıcı, 127.0.0.1 üzerinde tek sunucu.

## Bulgular

| # | Grup | Bulgu | Durum |
|---|---|---|---|
| 1 | Düzeltilmeli | Eval, aynı türden ikinci bir sırrın kaçırılmasını fark etmiyor | Düzeltildi |
| 2 | Olsa iyi olur | Dashboard her promptu iki kez gönderiyor | Düzeltildi |
| 3 | Olsa iyi olur | Yalnızca aktarma yapan gereksiz kod | Düzeltildi |

### 1. Eval, aynı türden ikinci sırrı görmüyor (`eval/run_eval.py`)
- **Ne:** CI'ın kalite kapısı olan algılama değerlendirmesi (eval), her satırda bulunan türleri beklenen türlerle karşılaştırır. README'deki recall sayıları buradan gelir.
- **Sorun:** Karşılaştırma küme (set) ile yapılıyordu, yani her tür bir satırda yalnızca bir kez sayılıyordu. 15 holdout satırında aynı türden 2-3 sır var (örneğin `h015`'te 3 TCKN). Analizci bunlardan birini kaçırsa bile eval %100 recall gösterirdi. "Maskele ve Gönder" seçildiğinde kaçan sır maskelenmeden LLM'e giderdi.

### 2. Dashboard her promptu iki kez gönderiyor (`backend/templates/dashboard.html`)
- **Ne:** Tablonun her satırı maskeli promptun tamamını gösteriyor. "Inspect" düğmesi de aynı olayı satır içi JSON olarak bir kez daha taşıyor.
- **Sorun:** Prompt 100.000 karaktere kadar çıkabiliyor ve sayfada 100 olay var. En kötü durumda sayfa yaklaşık 20 MB oluyor ve bunun yarısı kopya.

### 3. Yalnızca aktarma yapan kod (`backend/main.py`, `backend/encryption.py`)
- **Ne:** Analiz endpoint'i sonucu `.get(anahtar, varsayılan)` ile okuyordu. `encrypt_text` ise yalnızca loglayıp hatayı yeniden fırlatan bir `try/except` içindeydi.
- **Sorun:** `analyze_prompt` her zaman dört anahtarı da döndürüyor, yani varsayılanlar hiç devreye girmiyordu. Ekstra log satırı da `main.py`'nin zaten yazdığı hatanın tekrarıydı.

## Çözüm sırası ve gerekçesi

1. **Önce #1:** Gerçek bir sızıntıyı gizleyebilecek tek bulgu bu. Ayrıca README'deki sayıları değiştiriyor, o yüzden önce yapılması gerekiyordu.
2. **Sonra #2:** Kullanıcının gördüğü bir davranış değişiyor. Kendi testiyle ayrı tutuldu.
3. **En son #3:** Davranışı değişmeyen temizlik. Mevcut testler korumaya yetiyor.

## Yapılanlar

### #1: Düzeltildi
- `run_eval.py` artık tür kümesi yerine her türün **sayısını** karşılaştırıyor (`Counter`). `expected` listesinde iki kez yazılan bir tür, o türden iki sır demek.
- 15 holdout satırının etiketine sır sayısı eklendi: v1'de 8 satır, v2'de 7 satır. Sayıları elle belirledim: her satırı okuyup gerçek sır sayısını saydım. Analizcinin çıktısını etiket olarak kullanmadım, çünkü bu döngüsel olurdu.
- **Sonuç:** Yeni sayım, eskisinin gizlediği **bir gerçek kaçırmayı** ortaya çıkardı. `v2-006` satırındaki birbirine yapışık iki API anahtarından ikincisi (`tokenxsk-proj-...`) bulunmuyor. Holdout kuralına göre analizci bu satıra bakılarak ayarlanmadı; kaçırma README'de belgelendi.
- **Yeni sayılar:**

  | Set | Önce | Şimdi |
  |---|---|---|
  | Holdout v2 (precision / recall / F1) | 0,973 / 1,000 / 0,986 | 0,975 / 0,987 / 0,981 |
  | Holdout v1 (precision / recall) | 0,955 / 1,000 | 0,962 / 1,000 |
  | İç set | 1,000 / 1,000 | değişmedi |

  CI eşikleri (0,97 ve 0,9) hâlâ geçiyor.
- README'deki eval açıklaması, sürüm tablosu (yeni v0.15.0 sütunu) ve kategori tablosu güncellendi. `eval/HOLDOUT_RESULTS.md` yeniden üretildi. `HOLDOUT_V2_RESULTS.md` v0.13.1 baz çizgisi olduğu için ona dokunulmadı.
- **Dikkat:** Etiketlemek için bu 15 satır okundu. Holdout v2'nin bu 7 satırı artık "kör" sayılmaz. Bu durum README'de açıkça yazıyor.

### #2: Düzeltildi
- Tablo hücresi artık promptun ilk 300 karakterini gösteriyor (`truncate(300)`). Tam metin yalnızca bir kez, Inspect verisinin içinde gönderiliyor.
- **Ödünleşim:** Dashboard'daki arama yalnızca görünen metinde çalışıyor, yani artık ilk 300 karaktere bakıyor. README buna göre güncellendi.
- **Yeni test:** 5.500 karakterlik bir prompt sayfada tam olarak bir kez geçmeli. Düzeltme geri alınınca bu test **başarısız oluyor**.

### #3: Düzeltildi
- `main.py`: `return AnalyzeResponse(**analyzer.analyze_prompt(payload.prompt))`.
- `encryption.py`: `encrypt_text` artık tek satır. Hata yine yukarıdaki katmanda loglanıyor.

## Doğrulama

- **Backend:** `pytest` ile 360 test geçti (1 yeni test).
- **Eklenti:** 7 + 54 + 19 test geçti.
- **Eval:** Üç eval kapısının üçü de geçiyor (çıkış kodu 0).
- README ve CHANGELOG'daki test sayıları ve 0.15.0 notları güncellendi. Sürüm 0.15.0 olarak kaldı, çünkü 0.15.0 henüz yayınlanmadı (PR #47 açık, etiket yok).

## Kontrol edilmeyenler

- ChatGPT, Claude ve Gemini'nin gerçek sayfalarında davranış denenmedi.
- Satır başına birden fazla sır içeren satırları bir sezgisel (heuristic) tarayıcıyla buldum: ≥10 haneli sayı dizileri ve bilinen anahtar ön ekleri. Bu tarayıcının yakalamadığı bir çoklu sır satırı kalmış olabilir.
- `eval/generate_dataset.py`, `docs/design/` ve açık Dependabot PR'ları incelenmedi.
