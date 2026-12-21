# FROST BOOST

## Что входит в проект
- `index.html` — сайт, встроенные стили и клиентский JavaScript; личный кабинет, регистрация/вход по почте и паролю, вход Google, экран блокировки аккаунта и интерфейс технического обслуживания.
- `server.js` — Node.js / Express API, проверка Google ID Token, хранение пользователей и регистраций, серверная блокировка аккаунтов, список пользователей в админке, настройки режима обслуживания, отзывы и заявки.
- `package.json` — зависимости и команда запуска.

## Локальный запуск
```bash
npm install
ADMIN_PASSWORD="your-strong-admin-password" npm start
```

Сайт откроется на `http://localhost:3000`. Админ-панель: `http://localhost:3000/#owner`.

## Переменные окружения
Настроить в Render → Environment:

- `ADMIN_PASSWORD` — обязательный сложный пароль входа в админ-панель.
- `GOOGLE_CLIENT_ID` — необязательно; OAuth 2.0 Web Client ID для входа через Google.
- `SESSION_SECRET` — рекомендуется задать длинный случайный секрет и не менять его при обычных деплоях, иначе пользователям потребуется войти заново.
- `DATA_FILE` — путь к файлу данных. Для Render Persistent Disk, смонтированного в `/var/data`, укажи `DATA_FILE=/var/data/data.json`.

## Постоянное хранение на Render
Подключи Persistent Disk к сервису и задай mount path `/var/data`, затем добавь `DATA_FILE=/var/data/data.json`. Без постоянного диска локальный `data.json` может быть потерян при пересоздании контейнера/деплое. Не публикуй `data.json`, `SESSION_SECRET` или `ADMIN_PASSWORD`.

## Авторизация и администрирование
- Регистрация по имени, почте и паролю (пароль хранится в виде scrypt-хеша; подтверждение почты письмом в этой версии не настроено).
- Вход по почте/паролю и Google; аккаунты с одинаковой почтой связываются.
- Личный кабинет показывает почту, способ входа и дату регистрации.
- В админке `/#owner` раздел «Пользователи» показывает зарегистрированные аккаунты, почту, источник входа, дату регистрации и статус.
- Блокировка/разблокировка выполняется на сервере. При блокировке действующие сессии получают отказ при следующей проверке; клиентская часть проверяет сессию периодически и при возвращении на вкладку.
- Раздел «Техническое обслуживание» позволяет закрыть весь публичный сайт или временно отключить отдельные разделы: форматы, заказ, отзывы, калькулятор, галерею, звания SO2 и FAQ.

## Ограничения текущей версии
- Подтверждение email по письму и восстановление забытого пароля пока не реализованы.
- Глобальный экран обслуживания закрывает интерфейс сайта; сервер дополнительно отклоняет отправку заказов и отзывов. Для отдельного HTTP-уровня ограничения всех статических ресурсов потребуется отдельная серверная конфигурация.

## Важно
Для входа через Google добавь точный домен сайта в список Authorized JavaScript origins в Google Cloud Console. На сайте без настроенного `GOOGLE_CLIENT_ID` регистрация и вход через почту/пароль продолжают работать.


## Дополнительные функции админки
- Кнопка быстрого доступа к админ-панели появляется только после успешного входа администратора.
- Управление блокировками: причина, инициатор, срок (пресеты или произвольное число дней), опциональная блокировка браузерного device token.
- Объявления администрации для всех посетителей.
- Тикеты поддержки: авторизованные пользователи создают обращения из личного кабинета, администратор отвечает и меняет статус.

Для блокировки устройства используется случайный идентификатор браузера в localStorage, а не скрытый аппаратный fingerprint. Он помогает ограничить повторную регистрацию в том же браузере, но не является абсолютной защитой: очистка данных браузера или другой браузер создадут новый идентификатор. Сообщите об этом пользователям в политике конфиденциальности.


## FROST BOOST Admin 1.4 — Real-Time (SSE)

### Live updates
- Server-Sent Events are available at `/api/events`; clients first request a short-lived opaque stream ticket from `/api/events/ticket`.
- Admin user lists, ban/unban state, support tickets, order counts, reviews, site settings and announcements refresh without reloading the page.
- A connected banned account receives an immediate ban event and the branded blocked screen. Protected API requests are independently checked on the server.
- Admin toast notifications announce new registrations, bans, tickets, orders and settings changes.
- The admin overview includes active SSE sessions and a recent activity feed. The session count is connections/tabs, not a verified count of unique people.

### Security and deployment notes
- Admin API routes remain protected by the server-issued admin token; SSE admin tickets are short-lived and bound to that token.
- User SSE tickets are issued only after validating the signed user session. Ban state and auth-version revocation are checked server-side.
- SSE connections, admin tokens and stream tickets are held in process memory. Run one Render service instance for this build; multiple instances require shared session storage and a Redis/pub-sub or equivalent event bus for cross-instance broadcasts.
- Keep `DATA_FILE` on a Render Persistent Disk (for example `/var/data/data.json`) and keep `SESSION_SECRET`, `ADMIN_PASSWORD`, and `GOOGLE_CLIENT_ID` in Environment Variables. Do not commit `data.json` or secrets to GitHub.
- Device blocking uses the browser/device identifier supplied by the client; it is not hardware attestation and can be reset by clearing browser data or switching browsers.

### Deploy
1. Replace `index.html`, `server.js`, `package.json`, and `README.md` in the repository root.
2. Commit the changes and deploy the latest commit on Render.
3. Confirm the service has the environment variables and persistent disk configured.
4. Open two browser sessions: log in as admin in one and as a test user in the other; test a timed ban and unban to verify live events.


## Обновление 1.4.1 — исправления тикетов и маршрута админки

- В личном кабинете раздел поддержки переименован в «Поддержка · Мои тикеты» и явно показывает историю обращений, статусы и дату сообщений.
- Пользователь может отправлять дополнительные сообщения в открытый тикет; администрация получает событие SSE, а ответ администрации появляется у пользователя без перезагрузки.
- Для тикетов добавлена серверная проверка владельца обращения: пользователь может читать и дополнять только собственные тикеты. Закрытый тикет нельзя продолжать.
- Админ-токен хранится в `sessionStorage` текущей вкладки и перепроверяется сервером после обновления страницы.
- Обычная пользовательская сессия больше не должна автоматически открывать экран ввода пароля админ-панели из-за оставшегося `#owner` в URL. Вход в админку через ссылку владельца остаётся доступен.

После замены файлов на GitHub выполните новый Deploy на Render. Для сохранения аккаунтов и тикетов используйте постоянный диск и `DATA_FILE=/var/data/data.json`.


## FROST BOOST Admin 1.5 — профили и отдельные аккаунты администраторов

- На главной странице есть нижняя центральная кнопка «Профиль».
- В профиле обычного пользователя почта скрыта по умолчанию и раскрывается кнопкой-глазом.
- Для email/password аккаунтов доступны изменение имени/почты с подтверждением текущим паролем и смена пароля. Google-only аккаунты пока не могут менять почту/пароль через эти формы.
- Выбор пользовательских тем удалён: дизайн сайта остаётся прежним.
- Публичный каталог администраторов доступен без раскрытия их почты, логинов и паролей.
- Первый вход владельца: логин `owner` и значение `ADMIN_PASSWORD` из переменных Render. При первом успешном входе создаётся защищённая запись владельца в persistent data file.
- Владелец может создавать отдельные аккаунты администраторов с индивидуальными логинами, хешированными паролями и уникальными тегами. Минимальная длина пароля администратора — 10 символов.
- Остальные администраторы входят по своим логину и паролю. Только владелец может создавать новые админ-аккаунты.

### Новые API
- `GET /api/admins` и `GET /api/admins/:tag` — публичные профили администрации.
- `POST /api/admin/accounts` и `GET /api/admin/accounts` — создание/просмотр админов только для владельца.
- `PATCH /api/auth/profile` и `POST /api/auth/password` — настройки обычного аккаунта.

Важно: изменения почты сейчас поддерживаются для локальных аккаунтов с паролем. Для Google-only аккаунтов имя можно изменить через активную сессию, а пароль можно впервые задать из профиля. Смена email требует отдельного подтверждения нового адреса и поэтому не выполняется без verification flow.
