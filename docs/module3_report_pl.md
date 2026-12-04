# DoomVault

## Monitorowanie i rejestrowanie zdarzeń bezpieczeństwa - implementacja i weryfikacja

**Moduł 3 - Dokumentacja techniczna**  
**Wariant indywidualny: 10**  
**Data opracowania raportu:** 4 grudnia 2026 r.  
**Repozytorium kodu źródłowego:** https://github.com/Jay-S99/CyberSec_Lab

Dokument opisuje implementację monitorowania bezpieczeństwa we Flasku i udokumentowaną weryfikację ręczną, popartą 22 rysunkami. Materiał dowodowy przedstawia zarejestrowane sesje weryfikacyjne, a nie nowe uruchomienie testów. Wersja angielska jest dostępna w [module3_report.md](module3_report.md). DoomVault to nieoficjalny, edukacyjny projekt fanowski, niezwiązany z Marvel ani Disney.

## 1. Wprowadzenie

Monitorowanie bezpieczeństwa łączy pojedyncze działania w aplikacji w historię umożliwiającą ustalenie odpowiedzialności. Zdarzenie audytowe opisuje, kto wykonał działanie, co się stało, kiedy nastąpiło i czy operacja zakończyła się powodzeniem. Kontekst ma zasadnicze znaczenie: nieudane uwierzytelnienie i zablokowanie konta przez administratora wymagają odmiennej interpretacji, mimo że oba zdarzenia uniemożliwiają dostęp.

Znaczniki czasu UTC pozwalają porównywać zdarzenia bez niejednoznaczności wynikających z lokalnych zmian czasu. Nie dowodzą jednak poprawności zegara komputera. Wpisy powinny dostarczać kontekstu potrzebnego do analizy, z pominięciem danych uwierzytelniających i tajnych danych sesji. Znaczenie mają również zasady retencji i kontroli dostępu, ponieważ historia przydatna w analizie incydentu gromadzi informacje o użytkownikach i zachowaniu systemu. OWASP przedstawia zalecenia dotyczące rejestrowania zdarzeń w aplikacjach [1], a NIST opisuje procesy zarządzania dziennikami w organizacji [2].

Wstrzykiwanie do dziennika (log injection) występuje wtedy, gdy niezaufane dane wejściowe zostają zinterpretowane jako struktura dziennika, umożliwiając tworzenie mylących wpisów lub pól. Strukturalny zapis danych, walidacja identyfikatorów zdarzeń i kontrolowane wyświetlanie ograniczają niejednoznaczność. Platforma SIEM (Security Information and Event Management) zbiera zdarzenia z wielu systemów i koreluje je na potrzeby analizy. DoomVault stanowi niewielki, lokalny przykład dydaktyczny z dwiema stałymi regułami, a nie pełny system SIEM. Rejestrowanie zdarzeń bezpieczeństwa wpisuje się także w szerszą perspektywę ryzyka aplikacyjnego przedstawioną w OWASP Top 10 [3].

## 2. Cele projektu i wariant 10

DoomVault rozwija mechanizmy uwierzytelniania i autoryzacji z Modułu 1 oraz ochronę przed botami i mechanizmy pułapkowe z Modułu 2. Moduł 3 wprowadza trwały dziennik bezpieczeństwa, weryfikację integralności, administracyjną przeglądarkę dziennika, eksport CSV, korelację zdarzeń i powiadomienia wewnątrz aplikacji.

| Wymaganie | Zastosowane rozwiązanie |
| --- | --- |
| Wariant indywidualny | 10 |
| Przechowywanie dziennika | Tabela SQLite `security_events` |
| Algorytm integralności | SHA-512 obliczany z kanonicznego JSON zdarzenia i poprzedniego skrótu |
| Przechowywanie skrótów | Kolumny `previous_hash` i `entry_hash` |
| Wspólna reguła detekcji | Co najmniej pięć nieudanych prób hasła dla jednego konta w ciągu pięciu minut |
| Reguła indywidualna | Jeden administrator blokuje lub usuwa co najmniej trzy różne konta w ciągu dziesięciu minut |
| Kanał powiadomień | Trwałe alerty w interfejsie dostępnym wyłącznie administratorowi |

SQLite odpowiada potrzebom lokalnego laboratorium, ponieważ udostępnia zapytania SQL i transakcje bez osobnego serwera bazodanowego [5]. Przydatność w tym zastosowaniu nie oznacza przydatności do scentralizowanego monitorowania o dużym natężeniu zdarzeń. Aplikacja przechowuje alerty oddzielnie od dziennika, a ich utworzenie rejestruje w chronionym dzienniku.

## 3. Rejestrowanie zdarzeń bezpieczeństwa

### 3.1 Rzeczywiste pola dziennika

Plik `schema.sql` definiuje poniższe pola. Tożsamość wykonawcy działania jest oddzielona od tożsamości konta docelowego: administrator może wykonywać operacje na cudzym koncie, a nieuwierzytelniona próba może dotyczyć znanego konta.

| Pole | Znaczenie |
| --- | --- |
| `id` | Całkowitoliczbowy klucz główny; określa kolejność przechodzenia łańcucha |
| `user_id` | Użytkownik wykonujący działanie, jeżeli można je przypisać uwierzytelnionej tożsamości |
| `actor_type` | USER, UNAUTHENTICATED, SYSTEM; schemat dopuszcza także starszą wartość UNKNOWN |
| `target_user_id` | Konto objęte działaniem, jeżeli jest znane |
| `ip_address` | Adres źródłowy, zwykle z Flask `request.remote_addr` |
| `event_type` | Walidowany identyfikator działania przeznaczony do przetwarzania maszynowego |
| `description` | Opis kontekstu o ograniczonej długości |
| `outcome` | SUCCESS lub FAILURE; schemat dopuszcza starsze wartości NULL |
| `created_at` | Tekstowy znacznik czasu UTC |
| `previous_hash` | Skrót poprzedniego wpisu albo wartość początkowa łańcucha |
| `entry_hash` | Skrót bieżącego zdarzenia wraz ze skrótem poprzednika |

Funkcja `record_security_event()` w `security/security_log.py` centralizuje zapis. Sprawdza typy zdarzeń według wzorca `[a-z][a-z0-9_]{0,63}`, weryfikuje kombinacje wykonawcy i wyniku oraz ogranicza opisy do 512 znaków, a adresy do 64 znaków. Znaki niedrukowalne, w tym znaki nowej linii, zastępowane są znakami zapytania. Ogranicza to możliwości wstrzykiwania do dziennika, ale nie oznacza, że można bezpiecznie zapisywać dowolne dane wrażliwe.

Jeżeli funkcja samodzielnie zarządza transakcją, rozpoczyna ją przez `BEGIN IMMEDIATE`, dodaje zdarzenie, oblicza skrót na podstawie zapisanego rekordu i zapisuje oba skróty. Odpowiednie zdarzenia są następnie przekazywane do detekcji w tej samej transakcji. Wyjątek powoduje wycofanie samodzielnie rozpoczętej transakcji. Przy wywołaniu wewnątrz innej transakcji to kod wywołujący odpowiada za zatwierdzenie lub wycofanie zmian.

### 3.2 Kategorie rejestrowanych zdarzeń

| Obszar | Rzeczywiste identyfikatory ze sprawdzonej implementacji |
| --- | --- |
| Uwierzytelnianie | `login_success`, `login_failure` |
| Sesje i wylogowanie | `session_created`, `session_expired`, `session_revoked`, `session_logout` |
| Ochrona logowania | `account_temporarily_locked`, `account_lockout_expired`, `ip_rate_limit_triggered`, `login_honeypot_triggered` |
| Zmiany haseł | `password_change_success`, `password_change_failed`; obsługa `user_password_reset` / `password_reset` w funkcji pomocniczej |
| Administracja użytkownikami | `user_created`, `user_updated`, `user_role_changed`, `user_blocked`, `user_unblocked`, `user_deleted` |
| Konfiguracja bezpieczeństwa | `security_setting_changed`, `password_policy_enabled`, `password_policy_disabled`, `password_validity_changed`, `session_timeout_changed`, `forbidden_word_added`, `forbidden_word_updated`, `forbidden_word_deleted` |
| Dostęp i przepływ pracy | `authorization_denied`, `workflow_transition_denied` |
| Pułapki i ochrona przed botami | `canary_account_triggered`, błędy lub niedostępność weryfikacji Turnstile, zdarzenia związane z wysyłaniem powiadomienia pułapki |
| Operacje audytowe | `audit_integrity_verified`, `audit_log_exported`, `security_alert_triggered` |

Ten sam mechanizm obsługuje dodatkowe zdarzenia cyklu życia dossier i incydentów. Tabela przedstawia kategorie potwierdzone kodem, a nie twierdzenie, że każdy typ występuje na dostarczonych zrzutach. Ścieżka zmiany hasła zapisuje wynik i kontekst, nigdy wprowadzone hasło.

### 3.3 Rzeczywisty przykład bezpiecznego wpisu

Poniższy przykład przepisano z interfejsu dziennika widocznego na rysunkach 3 i 4; nie jest to sztucznie utworzony rekord bazy. Zachowano oryginalną treść techniczną:

```text
Event ID: 156
Timestamp UTC: 2026-12-04T21:19:24Z
Actor: ADMIN
Affected user: none displayed
Source IP: 127.0.0.1
Event type: audit_integrity_verified
Description: Audit integrity verified; checked_entries=155.
Outcome: SUCCESS
```

Adres pętli zwrotnej i nazwę konta laboratoryjnego zachowano jako przydatne, niepoufne elementy dowodowe. Fragment nie ujawnia danych uwierzytelniających. Interfejs nie pokazuje kolumn skrótów; dodatkowe zapytanie SQLite na rysunku 22 pokazuje je bezpośrednio.

## 4. Integralność dziennika audytowego z SHA-512

### 4.1 Reprezentacja kanoniczna i łączenie wpisów

SHA-512 generuje skrót o długości 512 bitów, przedstawiany tutaj jako 128 małych znaków szesnastkowych. Python udostępnia implementację przez `hashlib.sha512()` [4]. Chronione są dokładnie pola `id`, `user_id`, `actor_type`, `target_user_id`, `ip_address`, `event_type`, `description`, `outcome` i `created_at` oraz `previous_hash`.

Poniższa kompletna funkcja jest autentycznym, krótkim fragmentem pliku `security/audit_integrity.py`:

```python
def calculate_entry_hash(event, previous_hash):
    payload = {field: event[field] for field in AUDIT_FIELDS}
    payload["previous_hash"] = previous_hash
    canonical_event = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha512(canonical_event.encode("utf-8")).hexdigest()
```

Sortowanie kluczy, zwarte separatory, kodowanie UTF-8 i zachowanie znaków spoza ASCII zapewniają powtarzalną serializację. Wartości zachowują typy JSON; pusta tożsamość różni się od wartości tekstowej. Sama kolumna skrótu jest pomijana, aby uniknąć zależności cyklicznej. Pierwszy wpis korzysta z `GENESIS_HASH = "0" * 128`, a każdy kolejny ze skrótu `entry_hash` zapisanego dla poprzedniego wpisu. Rysunek 22 przedstawia rzeczywiste zapytanie SQLite zwracające identyfikatory 150-141 malejąco, z wypełnionymi kolumnami `previous_hash` i `entry_hash`. Widoczny początek skrótu poprzednika w wierszu 150 odpowiada początkowi skrótu wpisu 149. Ucięte wartości komórek uniemożliwiają porównanie pełnych skrótów wyłącznie na podstawie tego zrzutu. Starsze wiersze zachowują wartości UNKNOWN dla wykonawcy i NULL dla wyniku; nie przepisano ich ani nie przedstawiono jako zdarzeń w nowym formacie.

Istniejące narzędzie inicjalizacyjne oblicza skróty całkowicie niezainicjalizowanej historii w rosnącej kolejności identyfikatorów. Częściowo zainicjalizowana historia jest odrzucana. Jest to operacja migracyjna, a nie dowód autentyczności rekordów sprzed migracji. Podczas przygotowywania sprawozdania nie inicjalizowano ani nie modyfikowano dziennika.

### 4.2 Weryfikacja i zaobserwowane wyniki

Funkcja `verify_audit_chain()` odczytuje wpisy w rosnącej kolejności identyfikatorów. Sprawdza stan inicjalizacji, szesnastkowy format skrótów, zgodność odwołania do poprzednika oraz świeżo obliczony skrót treści. Wynik zawiera status, liczbę poprawnie sprawdzonych wpisów, identyfikator pierwszego naruszonego zdarzenia, przyczynę i czas weryfikacji UTC. Dostępne statusy to INTACT, TAMPERED i UNVERIFIABLE.

Rysunek 2 przedstawia nienaruszony dziennik ze 152 sprawdzonymi wpisami. Rysunki 7 i 8 dokumentują modyfikację treści w odizolowanej bazie i odrzucenie zdarzenia #1. Rysunki 9-11 pokazują poprawny stan początkowy ze 162 wpisami, usunięcie zdarzenia #1 z odizolowanej bazy i wykrycie zerwanego powiązania przy zdarzeniu #2. W tej demonstracji usunięto pierwszy wpis; nie jest to dowód osobnego eksperymentu z usunięciem wpisu środkowego. Usunięcie wpisu ze środka również zerwałoby powiązanie następnego zachowanego wpisu, o ile nie przeliczono by skrótów.

Administracyjny punkt końcowy weryfikacji wymaga uprawnienia `security.manage` i poprawnej walidacji CSRF. Funkcja weryfikująca odczytuje historyczne rekordy bez ich naprawiania. Po wyniku INTACT punkt końcowy dopisuje zdarzenie `audit_integrity_verified`; wyświetlana liczba sprawdzonych wpisów nie obejmuje więc tego nowego rekordu. Nieudana weryfikacja nie dopisuje takiego zdarzenia sukcesu. Rysunek 21 przedstawia późniejszy poprawny wynik z 221 sprawdzonymi wpisami.

### 4.3 Ograniczenia mechanizmu

Łańcuch nie wykorzystuje tajnego klucza. Osoba mogąca przepisać bazę i przeliczyć wszystkie kolejne skróty może utworzyć wewnętrznie spójną historię zastępczą. Usunięcie ostatniego wpisu lub całej końcowej części dziennika nie pozostawia następnego powiązania, którego sprawdzenie mogłoby ujawnić błąd; nawet pusty, zainicjalizowany dziennik otrzymuje wynik poprawny. Implementacja nie posiada niezależnie zaufanego zewnętrznego skrótu końcowego, podpisu ani uwierzytelnionego punktu kontrolnego pozwalającego wykryć takie skrócenie. Nie potrafi także dowieść, że pominięte zdarzenia kiedykolwiek zarejestrowano, że zegar komputera był poprawny ani że zachowano modyfikowalne pola statusu odczytu alertów.

Zewnętrznie chronione punkty kontrolne, podpisane skróty, niezależne przesyłanie dzienników i ograniczenie dostępu do bazy mogłyby zwiększyć wiarygodność, ale nie są tutaj przedstawiane jako wdrożone. Łańcuch SHA-512 wykrywa pewne zmiany; nie zapobiega zapisowi do bazy i nie zapewnia niezaprzeczalności.

## 5. Przeglądanie dziennika bezpieczeństwa i eksport

Interfejs administratora pod `/admin/security-logs` wymaga `security.manage`. Można łączyć filtry powiązanego użytkownika, początkowej i końcowej daty UTC oraz typu zdarzenia. Filtr użytkownika dopasowuje wykonawcę albo konto docelowe. Daty są interpretowane jako dni kalendarzowe: początek jest włączną granicą o północy UTC, a wybrana data końcowa zostaje przekształcona w wyłączną granicę następnego dnia. Nieprawidłowi użytkownicy, typy zdarzeń, daty, zakresy i parametry stronicowania są odrzucane.

Rzeczywisty fragment filtrowania z `modules/security_log_explorer.py`:

```python
if filters.user_id is not None:
    conditions.append("(e.user_id = ? OR e.target_user_id = ?)")
    parameters.extend((filters.user_id, filters.user_id))
if filters.start_utc:
    conditions.append("e.created_at >= ?")
    parameters.append(filters.start_utc)
if filters.end_utc:
    conditions.append("e.created_at < ?")
    parameters.append(filters.end_utc)
if filters.event_type:
    conditions.append("e.event_type = ?")
    parameters.append(filters.event_type)
```

Wartości są przekazywane jako parametry SQL. Wyniki porządkowane są malejąco według czasu, a następnie identyfikatora, przy rozmiarach strony 25 lub 50 wpisów. Przeglądanie, filtrowanie i stronicowanie nie przepisują historycznych wpisów. Rysunki 3 i 4 pokazują filtr `audit_integrity_verified`, a rysunek 6 łączy ADMIN z `audit_log_exported`. Pola dat są widoczne, lecz dostarczone materiały nie pokazują skutecznego zapytania z niepustym wynikiem po zastosowaniu filtra daty.

Eksport CSV korzysta z żądania POST do `/admin/security-logs/export`, chronionego przez CSRF. Eksport obejmuje cały przefiltrowany wynik, a nie tylko bieżącą stronę, do limitu 10 000 wierszy; przekroczenie limitu powoduje odrzucenie eksportu. Plik zawiera dziewięć czytelnych kolumn, kodowanie UTF-8 z BOM i zakończenia linii CRLF. Wartości rozpoczynające się po białych znakach od znaków przypominających formuły otrzymują apostrof, aby ograniczyć interpretowanie ich jako formuł arkusza.

Rysunek 5 pokazuje wyeksportowany dziennik otwarty w Excelu, z trzema wierszami danych. Rysunek 6 przedstawia odpowiadający mu wpis eksportu z `records=3` i wybranymi filtrami. Są to dowody wykonania eksportu; oryginalnego pliku CSV nie dostarczono do niezależnego sprawdzenia jego zawartości bajtowej. CSV pomija kolumny skrótów i stanowi wyciąg raportowy, a nie samoweryfikującą się kopię całego łańcucha.

Kod `modules/admin.py` wybiera eksportowane rekordy przed zapisaniem zdarzenia eksportu. Poniższy autentyczny fragment przedstawia metadane audytowe:

```python
record_security_event(
    connection,
    "audit_log_exported",
    "Security log CSV generated; "
    f"records={len(events)}; "
    f"filters={security_log_explorer.describe_filters(filters)}.",
    actor_id=g.user["id"],
    outcome="SUCCESS",
    now=now,
)
```

Audyt eksportu rejestruje wygenerowanie pliku, a nie dowód jego zapisania lub otwarcia przez odbiorcę. Wcześniejsze wpisy pozostają niezmienione, a dziennik otrzymuje nowe zdarzenie.

## 6. Reguły wykrywania zdarzeń bezpieczeństwa

### 6.1 Powtarzające się nieudane próby hasła

Reguła `failed_login_burst` uwzględnia zdarzenia `login_failure` z wynikiem FAILURE we włącznym, ruchomym oknie 300 sekund kończącym się na zdarzeniu wyzwalającym. Pięć pasujących rekordów powoduje utworzenie alertu HIGH. Znane konta korelowane są przez `target_user_id`, a nieznane przez dokładny opis `login_failure:<64-hex-digest>`. Skrót ten jest wynikiem SHA-256 nazwy użytkownika po usunięciu skrajnych białych znaków i ujednoliceniu wielkości liter; nie jest skrótem hasła ani gwarancją anonimizacji.

Poniższe stałe pochodzą z `security/threat_detection.py`:

```python
FAILED_LOGIN_RULE = "failed_login_burst"
ADMIN_ABUSE_RULE = "mass_account_disabling"
FAILED_LOGIN_THRESHOLD = 5
FAILED_LOGIN_WINDOW_SECONDS = 300
ADMIN_ABUSE_THRESHOLD = 3
ADMIN_ABUSE_WINDOW_SECONDS = 600
```

Ścieżka logowania sprawdza CSRF, honeypot i Turnstile przed obsługą hasła. Odrzucenie CAPTCHA i zdarzenia honeypot nie są więc automatycznie liczone jako błędy hasła. Aktywne ograniczenia mogą zatrzymać obsługę przed zapisaniem kolejnego `login_failure`. Ograniczanie prób dla konta i IP korzysta z osobnego, 15-minutowego okna oraz takiego samego czasu blokady, przy domyślnych limitach odpowiednio pięciu i dwudziestu błędów. Ustawienie niższych limitów może uniemożliwić zgromadzenie pięciu błędnych prób hasła; ustawienia zapobiegawcze i stały próg korelacji to odrębne mechanizmy.

Rysunek 13 pokazuje odliczanie blokady 13:56 i testowy widżet Turnstile. Jest to materiał laboratoryjny, a nie dowód produkcyjnej konfiguracji CAPTCHA. Rysunki 14 i 15 przedstawiają alert HIGH, pięć zdarzeń dowodowych #165-#169, konto docelowe `agent01` (#5), zdarzenie wyzwalające #169 oraz czas utworzenia UTC 2026-12-04T21:47:10Z.

### 6.2 Blokowanie i usuwanie kont przez administratora

Reguła `mass_account_disabling` wybiera udane zdarzenia `user_blocked` i `user_deleted` wykonane przez tego samego użytkownika we włącznym oknie 600 sekund. Liczy różne konta docelowe, więc zablokowanie i usunięcie jednego konta nie oznacza dwóch kont. Ścieżka operacji administracyjnych egzekwuje uprawnienia; detektor opiera się na przypisanych wykonawcy zdarzeniach dziennika, zamiast niezależnie dowodzić jego historycznej roli.

Poniższy autentyczny fragment wykonywany jest po wybraniu zdarzeń kandydujących:

```python
target_ids = list(dict.fromkeys(row["target_user_id"] for row in rows))
if len(target_ids) < ADMIN_ABUSE_THRESHOLD:
    return None
```

Automatyczne zdarzenia `account_temporarily_locked` są wyłączone, ponieważ stanowią inny typ zdarzenia i nie oznaczają udanej administracyjnej operacji wyłączenia konta. Rysunki 16 i 17 przedstawiają alert CRITICAL: wykonawcę ADMIN, trzy różne konta `editor01` (#3), `editor02` (#4) i `reader01` (#7), zdarzenia dowodowe #172-#174, zdarzenie wyzwalające #174 i czas utworzenia UTC 2026-12-04T21:51:29Z. Zrzuty nie potwierdzają osobnego scenariusza skutecznego usunięcia użytkownika.

### 6.3 Moment uruchamiania i eliminowanie duplikatów

Detekcja działa synchronicznie, gdy centralny mechanizm dopisuje jeden z trzech obsługiwanych typów zdarzeń. Nie zakłada się okresowego odpytywania w tle. Funkcja `_create_alert()` wstrzymuje utworzenie kolejnego alertu, jeżeli dla tej samej reguły i klucza korelacji istnieje już alert utworzony nie wcześniej niż początek okna. Wstrzymanie nie zależy od tego, czy poprzedni alert został przeczytany. Nowe kwalifikujące się zdarzenie po upływie tego okresu może utworzyć następny alert. Istniejące alerty zachowują pierwotny zestaw dowodów, zamiast gromadzić każde kolejne pasujące zdarzenie.

Zapytanie eliminujące duplikaty zawiera dolną granicę czasu bez górnej, więc implementacja zakłada zwykle chronologiczną kolejność dodawania wpisów. Rekordy z datą wsteczną nie są przedstawiane jako w pełni obsługiwany mechanizm ponownego odtwarzania historii.

## 7. Alerty bezpieczeństwa wewnątrz aplikacji

Tabela `security_alerts` trwale przechowuje regułę, poziom istotności, tytuł, opis, klucz korelacji, identyfikatory wykonawcy i konta docelowego, identyfikator zdarzenia wyzwalającego, liczbę dopasowań, identyfikatory zdarzeń dowodowych w JSON, identyfikatory objętych kont, czas utworzenia UTC, znacznik odczytu i czas odczytu. Obsługiwane poziomy to HIGH i CRITICAL. Listy i szczegóły wymagają `security.manage`; istniejący model pięciu ról udostępnia tę funkcję administracyjną bez roli audytora.

Liczniki nieprzeczytanych alertów zliczają zapisane rekordy z `is_read = 0`. Oznaczenie jako przeczytane odbywa się przez POST chroniony CSRF i w transakcji zmienia `is_read` oraz `read_at_utc`. Stan jest wspólny dla alertu, a nie osobną historią potwierdzeń każdego administratora. Rysunki 18 i 19 pokazują dwa zapisane alerty, z których jeden pozostaje nieprzeczytany, odpowiednio po polsku i angielsku. Rysunek 20 przedstawia HTTP 403 pod adresem dziennika bezpieczeństwa; sam zrzut nie identyfikuje roli użytkownika, któremu odmówiono dostępu.

Utworzenie alertu dopisuje `security_alert_triggered` przez ten sam mechanizm dziennika SHA-512. Poniższy autentyczny fragment `_create_alert()` pokazuje to powiązanie:

```python
record_security_event(
    connection,
    "security_alert_triggered",
    f"Security alert triggered; rule_id={rule_id}; severity={severity}; "
    f"triggering_event_id={event['id']}; matching_count={count}.",
    actor_id=actor_user_id,
    actor_type="USER" if actor_user_id is not None else "SYSTEM",
    target_user_id=target_user_id,
    outcome="SUCCESS",
    now=_parse_event_time(event["created_at"]),
)
```

SUCCESS oznacza tu powodzenie operacji generowania alertu, a nie nieszkodliwość podejrzanej aktywności. Osobny rekord alertu, dane dowodowe JSON i status odczytu nie są bezpośrednio objęte obliczaniem łańcucha skrótów. W sprawdzonej ścieżce oznaczenie jako przeczytane nie dopisuje osobnego zdarzenia audytowego. Powiadomienia wariantu 10 pozostają w aplikacji; nie deklaruje się przekazania ich do zewnętrznego SIEM ani odbioru webhooka.

## 8. Weryfikacja ręczna i wyniki

Rozdział podsumowuje dostarczone materiały z Task11.2. Na potrzeby sprawozdania nie wykonywano symulacji ataków, żądań do aplikacji, zmian haseł, zapisów do dziennika ani demonstracji niszczących dane.

| Scenariusz | Zaobserwowany wynik | Materiał |
| --- | --- | --- |
| Początkowy poprawny dziennik | 152 poprawnie sprawdzone wpisy | Rysunek 2 |
| Historia operacji dziennika | Widoczne dwa udane wpisy weryfikacji | Rysunki 3-4 |
| Generowanie CSV | Trzy wyeksportowane wiersze w Excelu i audytowana liczba trzech | Rysunki 5-6 |
| Modyfikacja w odizolowanej bazie | Zmieniono #1; niezgodność treści przy #1, zero poprawnie sprawdzonych wpisów | Rysunki 7-8 |
| Stan przed usunięciem w kopii | 162 nienaruszone wpisy | Rysunek 9 |
| Usunięcie w odizolowanej bazie | Usunięto #1; nieprawidłowe powiązanie poprzednika przy #2 | Rysunki 10-11 |
| Pojawienie się powiadomienia | Licznik nieprzeczytanych wskazuje jeden alert | Rysunek 12 |
| Blokada zapobiegawcza | Widoczne odliczanie do ponownej próby | Rysunek 13 |
| Korelacja nieudanych logowań | Alert HIGH, pięć zdarzeń dowodowych | Rysunki 14-15 |
| Administracyjne wyłączanie kont | Alert CRITICAL, trzech różnych użytkowników | Rysunki 16-17 |
| Potwierdzenie odczytu | Dwa zapisane alerty, jeden nieprzeczytany; zmiana języka zachowuje widoczny stan | Rysunki 18-19 |
| Ograniczenie dostępu do dziennika | HTTP 403 pod adresem dziennika | Rysunek 20 |
| Późniejszy poprawny dziennik | 221 wpisów sprawdzonych o 2026-12-04T22:23:05Z | Rysunek 21 |

Komunikaty konsoli jednoznacznie wskazują, że demonstracje modyfikacji i usunięcia dotyczyły odizolowanych baz. Porty przeglądarki 5001 i 5002 w oryginałach potwierdzają to rozdzielenie; raport nie zakłada modyfikacji bazy produkcyjnej. Późniejszy poprawny wynik jest osobnym zaobserwowanym stanem, a nie dowodem naprawienia zmodyfikowanych kopii. Liczby różnią się, ponieważ zrzuty wykonano w różnych momentach dostarczonej sekwencji weryfikacyjnej.

Ograniczenia materiału: kolumny skrótów SQLite są widoczne na rysunku 22, lecz ich długie wartości są ucięte; nie pokazano eksperymentu z usunięciem końcówki dziennika; żaden zrzut nie dowodzi osobnego usunięcia wiersza środkowego, niepustego wyniku filtra daty, eksperymentu eliminowania duplikatów ani alertu administracyjnego wywołanego usunięciem konta. Zachowania te odróżniono od objaśnień opartych na kodzie.

## 9. Materiał dowodowy i zrzuty ekranu

Wszystkie 21 pierwotnych plików PNG oraz dodatkowy `db.PNG` były czytelne i zostały obejrzane. Oryginalną serię zamieszczono po jednym razie w kolejności liczbowych przyrostków, od DV30 do DV320, zachowując sekwencje przed i po operacji. Rysunki 1-11 dotyczą integralności i eksportu, 12-17 detekcji, 18-19 potwierdzenia odczytu i wersji językowych, rysunek 20 ograniczenia dostępu, a 21 końcowej obserwacji integralności. Rysunek 22 dodaje bezpośredni dowód przechowywania danych w SQLite. PDF korzysta z osobnych szerokich stron, aby zachować czytelność zrzutów.

Użyto wyłącznie kopii do raportu. Elementy przeglądarki zawierające niezwiązane z zadaniem prywatne zakładki zakryto nieprzezroczystą maską w DV37, DV38, DV312 i DV319. Wiersze znaku zachęty powłoki z nazwą komputera i użytkownika zamaskowano w DV36 i DV39. Maskowane pole hasła w DV312 dodatkowo zakryto, aby usunąć informację o długości danych uwierzytelniających. Zachowano wyniki aplikacji, przyczyny błędów, liczniki i identyfikatory dowodów. Nie zmieniono oryginalnych zrzutów i nie odtwarzano sztucznie wyników aplikacji.

![Rysunek 1](screenshots/module3/DV30.png)

*Rysunek 1. Ustawienia bezpieczeństwa administratora udostępniają weryfikację dziennika SHA-512 i wyjaśniają, że sprawdzenie nie naprawia łańcucha.*

![Rysunek 2](screenshots/module3/DV31.png)

*Rysunek 2. Poprawny wynik integralności dziennika: 152 sprawdzone wpisy o 2026-11-30T14:56:26Z.*

![Rysunek 3](screenshots/module3/DV32.png)

*Rysunek 3. Dziennik przefiltrowany według audit_integrity_verified; widoczne filtry użytkownika, dat UTC, typu zdarzenia, rozmiaru strony oraz przyciski weryfikacji i CSV.*

![Rysunek 4](screenshots/module3/DV33.png)

*Rysunek 4. Szczegóły dziennika po przewinięciu w poziomie potwierdzają wyniki SUCCESS dla dwóch wyświetlonych wpisów weryfikacji integralności.*

![Rysunek 5](screenshots/module3/DV34.png)

*Rysunek 5. Wyeksportowany dziennik otwarty w Excelu: dziewięć nagłówków kolumn i trzy wiersze danych; wąskie kolumny w oryginalnym zrzucie ucinają część wartości.*

![Rysunek 6](screenshots/module3/DV35.png)

*Rysunek 6. Połączone filtry ADMIN i audit_log_exported pokazują udany eksport, w tym records=3 i filtry użyte do wygenerowania pliku.*

![Rysunek 7](screenshots/module3/DV36.png)

*Rysunek 7. Konsola wskazuje modyfikację wyłącznie odizolowanej bazy: do zdarzenia #1 dodano znacznik ISOLATED TAMPERING DEMONSTRATION.*

![Rysunek 8](screenshots/module3/DV37.png)

*Rysunek 8. Weryfikacja zmodyfikowanej kopii odrzuca zdarzenie #1, ponieważ chroniona treść nie odpowiada zapisanemu skrótowi; zero wcześniejszych wpisów zweryfikowano poprawnie.*

![Rysunek 9](screenshots/module3/DV38.png)

*Rysunek 9. Osobny poprawny stan początkowy przed demonstracją usunięcia: 162 wpisy sprawdzone o 2026-12-04T21:41:10Z.*

![Rysunek 10](screenshots/module3/DV39.png)

*Rysunek 10. Konsola identyfikuje usunięcie zdarzenia #1 wyłącznie z odizolowanej bazy.*

![Rysunek 11](screenshots/module3/DV310.png)

*Rysunek 11. Po usunięciu weryfikacja wskazuje zdarzenie #2 jako pierwszy naruszony wpis z powodu nieprawidłowego powiązania z poprzednikiem.*

![Rysunek 12](screenshots/module3/DV311.png)

*Rysunek 12. Panel administratora pokazuje w licznikach nawigacji jeden nieprzeczytany alert bezpieczeństwa.*

![Rysunek 13](screenshots/module3/DV312.png)

*Rysunek 13. Laboratoryjna strona logowania pokazuje odliczanie 13:56 dla agent01 i udaną weryfikację testowego widżetu Turnstile; pole danych uwierzytelniających i prywatne elementy przeglądarki zamaskowano.*

![Rysunek 14](screenshots/module3/DV313.png)

*Rysunek 14. Lista alertów zawiera jeden nieprzeczytany alert failed_login_burst o poziomie HIGH.*

![Rysunek 15](screenshots/module3/DV314.png)

*Rysunek 15. Szczegóły alertu logowania wskazują agent01 (#5), pięć zdarzeń dowodowych #165-#169 i zdarzenie wyzwalające #169.*

![Rysunek 16](screenshots/module3/DV315.png)

*Rysunek 16. Widoczne są dwa nieprzeczytane alerty: mass_account_disabling o poziomie CRITICAL i failed_login_burst o poziomie HIGH.*

![Rysunek 17](screenshots/module3/DV316.png)

*Rysunek 17. Szczegóły alertu administracyjnego wskazują ADMIN, trzy różne konta docelowe, zdarzenia dowodowe #172-#174 i zdarzenie wyzwalające #174.*

![Rysunek 18](screenshots/module3/DV317.png)

*Rysunek 18. Polska lista zachowuje dwa zapisane alerty: failed_login_burst jest przeczytany, a mass_account_disabling pozostaje nieprzeczytany.*

![Rysunek 19](screenshots/module3/DV318.png)

*Rysunek 19. Angielska lista pokazuje ten sam stan dwóch alertów, jednego nieprzeczytanego, i dostępną akcję oznaczenia jako przeczytany.*

![Rysunek 20](screenshots/module3/DV319.png)

*Rysunek 20. Odpowiedź HTTP 403 z odmową dostępu do administracyjnego dziennika; zrzut nie ustala roli użytkownika, któremu odmówiono dostępu.*

![Rysunek 21](screenshots/module3/DV320.png)

*Rysunek 21. Późniejsza weryfikacja administratora potwierdza nienaruszony dziennik z 221 sprawdzonymi wpisami o 2026-12-04T22:23:05Z.*

![Rysunek 22](screenshots/module3/db.png)

*Rysunek 22. Zapytanie SQLite pokazuje dziesięć wpisów (ID 150-141), kolumny previous_hash i entry_hash, zdarzenia logowania i sesji oraz starsze rekordy; długie wartości skrótów są ucięte w komórkach.*

## 10. Odpowiedzi na pytania kontrolne

### 10.1 Dlaczego korzysta się ze sprawdzonych bibliotek logowania i rozwiązań SIEM?

Rozwijane biblioteki logowania zapewniają wielokrotnego użytku mechanizmy formatowania, filtrowania, obsługi wyjścia i błędów. Produkty SIEM dodają zbieranie, indeksowanie, korelację i analizę między systemami. Odtworzenie tych możliwości wymaga stałej pracy nad niezawodnością, skalowaniem, retencją, kontrolą dostępu i interoperacyjnością. Zalecenia NIST dotyczące zarządzania dziennikami w organizacji [2] stanowią przydatną podstawę planowania tych zadań. Stałe reguły DoomVault są przejrzyste dydaktycznie, ale nie zastępują rozproszonego zbierania danych ani operacyjnego zespołu monitorowania.

### 10.2 Dlaczego nie wolno zapisywać haseł w dziennikach, również haseł wpisanych błędnie?

Błędne hasło może nadal być poprawnym hasłem w innej usłudze albo ujawniać znaczną część zamierzonego sekretu. Dzienniki są często długo przechowywane, kopiowane, eksportowane i udostępniane większej liczbie osób niż magazyn danych uwierzytelniających. Zapis tekstu hasła tworzy kolejną drogę ujawnienia i narusza zasadę minimalizacji danych. Do analizy potrzebne są wynik i właściwy kontekst tożsamości, a nie wpisany sekret. DoomVault rejestruje metadane nieudanej próby oraz skrót znormalizowanej nazwy użytkownika do korelacji; nie należy mylić tego skrótu z zapisywaniem hasła.

### 10.3 Czym jest log injection?

Log injection to manipulowanie strukturą zapisów za pomocą niezaufanych danych wejściowych, na przykład nazwy użytkownika zawierającej nową linię i sfałszowany wpis sukcesu. Rozdzielanie pól, walidacja identyfikatorów, ograniczanie długości, zastępowanie znaków sterujących i bezpieczne kodowanie wyświetlanych danych ograniczają ryzyko. DoomVault używa strukturalnych rekordów SQLite i funkcji `_bounded_log_value()` dla tekstu. Powiązanym zagrożeniem przy eksporcie jest wstrzykiwanie formuł arkusza, obsługiwane oddzielnie przez `_safe_csv_cell()`. Żaden z tych mechanizmów nie uzasadnia zapisywania sekretów.

### 10.4 Jak mechanizm integralności wykrywa zmianę lub usunięcie wpisów i jak można go obejść?

Weryfikacja ponownie oblicza kanoniczny skrót SHA-512 każdego zdarzenia i porównuje skrót jego poprzednika z ostatnim zweryfikowanym skrótem. Zmiana treści bez przeliczenia powoduje niezgodność; usunięcie pierwszego lub środkowego rekordu zrywa powiązanie następnego zachowanego wpisu. Dostarczone demonstracje w odizolowanych kopiach pokazują zarówno niezgodność treści, jak i zerwane powiązanie po usunięciu pierwszego rekordu. Atakujący z pełnymi uprawnieniami do przepisywania danych może przeliczyć łańcuch. Usunięcie końcówki również pozostaje niewykryte, ponieważ nie istnieje zewnętrznie zaufany skrót końcowy. Chronione zewnętrzne punkty kontrolne lub podpisy byłyby dodatkowymi zabezpieczeniami, a nie istniejącymi gwarancjami DoomVault.

## 11. Wnioski końcowe - Moduły 1-3

Moduł 1 ustanawia granice tożsamości i dostępu przez obsługę danych uwierzytelniających z Argon2id, procesy haseł tymczasowych, politykę haseł, sesje po stronie serwera i autoryzację opartą na pięciu rolach. Mechanizmy te kontrolują dostęp do procesów dossier i incydentów. Wcześniejsze sprawozdanie opisuje te podstawy; w tym zadaniu nie powtarzano ich weryfikacji.

Moduł 2 dodaje zabezpieczenia zapobiegawcze i pułapkowe: serwerowe sprawdzanie Turnstile, obsługę honeypot, ograniczanie prób dla kont i IP, tożsamości pułapkowe bez możliwości uwierzytelnienia i obsługę pułapki DNS. Kod zawiera opcjonalną ścieżkę walidowanego żądania wychodzącego do Canarytokens; raport nie dowodzi jej skonfigurowania, dostarczenia powiadomienia ani odbioru webhooka. Podczas przygotowywania dokumentu nie uruchamiano pułapek.

Moduł 3 umożliwia analizę istotnych działań. Trwałe zdarzenia z kontekstem wspierają filtrowanie i eksport; łańcuch SHA-512 ujawnia określone zmiany dziennika; dwie reguły korelacji wskazują powtarzające się błędy uwierzytelniania i skupione w czasie administracyjne wyłączanie kont. Dostarczone materiały pokazują poprawne skanowanie dziennika, wykrycie naruszeń w odizolowanych kopiach, generowanie CSV, oba poziomy alertów, stan potwierdzenia odczytu i odpowiedź z odmową dostępu.

Łącznie moduły przedstawiają ochronę warstwową: kontrola dostępu i mechanizmy ochrony przed botami ograniczają działania, a dziennik i alerty wspierają późniejsze wykrywanie i analizę. Efektem dydaktycznym jest prześledzenie związku między działaniem w aplikacji, wpisem w dzienniku, skorelowanymi dowodami i powiadomieniem administratora. Ograniczenia pozostają wyraźne: zaufanie do lokalnej bazy, łańcuch bez klucza, niewykrywalne usunięcie końcówki, modyfikowalny stan alertów i brak wykazanej integracji ze scentralizowanym SIEM. Projekt jest aplikacją laboratoryjną, a nie dowodem odporności na wszystkie ataki lub certyfikatem zgodności.

## 12. Źródła i repozytorium

Oficjalne źródła techniczne sprawdzono 4 grudnia 2026 r. Lokalne ścieżki identyfikują przeanalizowaną implementację; analiza kodu nie stanowi nowego wyniku testów uruchomieniowych.

1. OWASP, Logging Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
2. K. Kent i M. Souppaya, NIST SP 800-92, Guide to Computer Security Log Management, wrzesień 2006. https://csrc.nist.gov/pubs/sp/800/92/final
3. OWASP, Top 10. https://owasp.org/Top10/
4. Dokumentacja Pythona, hashlib - Secure hashes and message digests. https://docs.python.org/3/library/hashlib.html
5. Dokumentacja SQLite, Appropriate Uses For SQLite. https://www.sqlite.org/whentouse.html
6. Repozytorium DoomVault: https://github.com/Jay-S99/CyberSec_Lab . Adres pochodzi z istniejącego sprawozdania projektu; nie sprawdzano zdalnej dostępności ani najnowszej opublikowanej wersji.
7. Lokalna implementacja: `schema.sql`, `security/security_log.py`, `security/audit_integrity.py`, `security/threat_detection.py`, `modules/security_log_explorer.py`, `modules/admin.py`, `auth/login.py`, `auth/login_protection.py` oraz odpowiednie funkcje pomocnicze uprawnień i pułapek.
8. Wcześniejsze lokalne sprawozdanie: `docs/project_report.md`, wykorzystane do podsumowania Modułu 1 i wskazania repozytorium. Materiał dowodowy: DV30.png do DV320.png oraz dodatkowy db.PNG w nadrzędnym katalogu CyberSecLab, łącznie 22 pliki PNG.

Zestaw dowodów zawiera wszystkie 22 przywołane zrzuty ekranu. Nie dołączono oryginalnego pliku CSV; jego wygenerowanie i widok w arkuszu udokumentowano na zrzutach.
