# NALI — Guia de configuração, regras de segurança, publicação e testes

Sistema de agendamento para nail designers em **um único arquivo de aplicação** (`index.html`, mais o `firebase-config.js` só com as credenciais), com Firebase Authentication e Cloud Firestore (plano gratuito Spark).

---

## 1. Configurar o Firebase

1. Acesse https://console.firebase.google.com e crie um projeto (pode desativar o Google Analytics).
2. **Authentication → Começar → Método de login → E-mail/senha → Ativar.**
3. **Firestore Database → Criar banco de dados** (modo produção; escolha uma região próxima, ex.: `southamerica-east1`).
4. **Firestore → Regras:** cole o conteúdo de `firestore.rules` (também na seção 2) e clique em **Publicar**.
5. **Configurações do projeto (engrenagem) → Seus apps → Web (`</>`)** → registre o app e copie o objeto `firebaseConfig`.
6. Abra `firebase-config.js` e cole os valores do `firebaseConfig` (o `index.html` o importa).
7. **Authentication → Configurações → Domínios autorizados:** adicione o domínio da Vercel (ex.: `nali.vercel.app`). `localhost` já vem autorizado.
8. (Recomendado) **App Check** com reCAPTCHA v3 para reduzir abuso das gravações públicas (ver limitações, seção 5).

> A `apiKey` do Firebase Web **não é segredo**; quem protege os dados são as regras do Firestore.

Nenhum índice composto é necessário: todas as consultas usam apenas filtros de igualdade.

---

## 2. Regras de segurança do Firestore (publicar no console)

```
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {

    // ---------- Funções auxiliares ----------
    function signedIn() { return request.auth != null; }
    function isOwner(pid) { return signedIn() && request.auth.uid == pid; }
    function optStr(d, k, mn, mx) {
      return !(k in d) || (d[k] is string && d[k].size() >= mn && d[k].size() <= mx);
    }

    // ---------- slugs: identificador público -> profissional ----------
    match /slugs/{slug} {
      allow get: if true;
      allow list: if false;
      allow create: if signedIn()
        && slug.matches('^[a-z0-9-]{3,30}$')
        && request.resource.data.keys().hasOnly(['professionalId'])
        && request.resource.data.professionalId == request.auth.uid;
      allow update: if false;
      allow delete: if isOwner(resource.data.professionalId);
    }

    // ---------- professionals: perfil público da profissional ----------
    // O telefone aqui é o contato do negócio e é público por definição.
    match /professionals/{uid} {
      allow get: if true;
      allow list: if false;
      allow create, update: if isOwner(uid)
        && request.resource.data.keys().hasOnly(['name','businessName','phone','description','slug','photo',
             'timezone','onboardingStep','onboardingDone','termsAcceptedAt','termsVersion','createdAt','updatedAt'])
        && optStr(request.resource.data, 'name', 2, 80)
        && optStr(request.resource.data, 'businessName', 2, 80)
        && optStr(request.resource.data, 'phone', 0, 20)
        && optStr(request.resource.data, 'description', 0, 300)
        // foto de perfil: JPEG em base64 (já reduzida pelo app), vazio = sem foto
        && (!('photo' in request.resource.data) || request.resource.data.photo == ''
            || (request.resource.data.photo is string && request.resource.data.photo.size() <= 100000
                && request.resource.data.photo.matches('data:image/jpeg;base64,.*')))
        && optStr(request.resource.data, 'timezone', 1, 50)
        && (!('onboardingStep' in request.resource.data) ||
            (request.resource.data.onboardingStep is int
             && request.resource.data.onboardingStep >= 1 && request.resource.data.onboardingStep <= 4))
        && (!('onboardingDone' in request.resource.data) || request.resource.data.onboardingDone is bool)
        && (!('slug' in request.resource.data) ||
            getAfter(/databases/$(database)/documents/slugs/$(request.resource.data.slug)).data.professionalId == uid);
      allow delete: if isOwner(uid); // exclusão da conta (LGPD)
    }

    // ---------- services: públicos para leitura ----------
    function validService(d) {
      return d.keys().hasOnly(['professionalId','name','description','price','durationMin','active','createdAt','updatedAt'])
        && d.name is string && d.name.size() >= 2 && d.name.size() <= 80
        && optStr(d, 'description', 0, 200)
        && d.price is number && d.price >= 0 && d.price <= 100000
        && d.durationMin is int && d.durationMin >= 15 && d.durationMin <= 180 && d.durationMin % 15 == 0
        && d.active is bool;
    }
    match /services/{id} {
      allow get, list: if true;
      allow create: if isOwner(request.resource.data.professionalId) && validService(request.resource.data);
      allow update: if isOwner(resource.data.professionalId)
        && request.resource.data.professionalId == resource.data.professionalId
        && validService(request.resource.data);
      allow delete: if isOwner(resource.data.professionalId); // exclusão da conta (LGPD)
    }

    // ---------- availability: horários públicos (id = uid da profissional) ----------
    match /availability/{uid} {
      allow get: if true;
      allow list: if false;
      allow create, update: if isOwner(uid)
        && request.resource.data.keys().hasOnly(['professionalId','days','breaks','daysOff',
             'minNoticeHours','pendingExpiryHours','updatedAt'])
        && request.resource.data.professionalId == uid
        && request.resource.data.minNoticeHours is int
        && request.resource.data.minNoticeHours >= 0 && request.resource.data.minNoticeHours <= 720
        && request.resource.data.pendingExpiryHours is int
        && request.resource.data.pendingExpiryHours >= 1 && request.resource.data.pendingExpiryHours <= 168;
      allow delete: if isOwner(uid); // exclusão da conta (LGPD)
    }

    // ---------- slotLocks: ocupação por faixas de 15 min (sem dados pessoais) ----------
    // id = {professionalId}_{YYYY-MM-DD}_{slot}. Criar uma trava que já existe
    // (e não expirou) é negado -> a gravação em lote inteira falha.
    function lockPublicOk(lockId, d) {
      let b = getAfter(/databases/$(database)/documents/bookings/$(d.bookingId)).data;
      return d.keys().hasOnly(['professionalId','bookingId','date','slot','expiresAt'])
        && d.slot is int
        && lockId == d.professionalId + '_' + d.date + '_' + string(d.slot)
        && b.professionalId == d.professionalId
        && b.date == d.date
        && b.status == 'pending'
        && d.slot * 15 >= b.startMin
        && d.slot * 15 < b.startMin + b.durationMin
        && d.expiresAt == b.expiresAt;
    }
    match /slotLocks/{lockId} {
      allow get, list: if true;
      allow create: if (signedIn() && isOwner(request.resource.data.professionalId))
        || lockPublicOk(lockId, request.resource.data);
      // reaproveitar uma trava de solicitação pendente já expirada
      allow update: if (isOwner(resource.data.professionalId)
          && request.resource.data.professionalId == resource.data.professionalId)
        || (resource.data.expiresAt < request.time && lockPublicOk(lockId, request.resource.data));
      allow delete: if isOwner(resource.data.professionalId);
    }

    // ---------- bookings: dados pessoais da cliente (somente a profissional lê) ----------
    function lockPath(d, slot) {
      return /databases/$(database)/documents/slotLocks/$(d.professionalId + '_' + d.date + '_' + string(slot));
    }
    function validNewBooking(d) {
      let svc = get(/databases/$(database)/documents/services/$(d.serviceId)).data;
      let av = get(/databases/$(database)/documents/availability/$(d.professionalId)).data;
      return d.keys().hasOnly(['professionalId','serviceId','serviceName','servicePrice','durationMin','date',
             'startMin','customerName','customerPhone','status','statusToken','createdAt','expiresAt'])
        && d.status == 'pending'
        && d.createdAt == request.time
        && svc.professionalId == d.professionalId && svc.active == true
        && d.serviceName == svc.name && d.servicePrice == svc.price && d.durationMin == svc.durationMin
        && d.customerName is string && d.customerName.size() >= 2 && d.customerName.size() <= 80
        && d.customerPhone is string && d.customerPhone.size() >= 10 && d.customerPhone.size() <= 15
        && d.date.matches('^[0-9]{4}-[0-9]{2}-[0-9]{2}$')
        && d.startMin is int && d.startMin >= 0 && d.startMin < 1440 && d.startMin % 15 == 0
        && d.statusToken is string && d.statusToken.size() >= 16
        && d.expiresAt > request.time
        && d.expiresAt <= request.time + duration.value(av.pendingExpiryHours, 'h')
        // as travas do primeiro e do último intervalo precisam existir no mesmo lote
        && existsAfter(lockPath(d, int(d.startMin / 15)))
        && existsAfter(lockPath(d, int((d.startMin + d.durationMin) / 15) - 1));
    }
    match /bookings/{id} {
      allow get: if isOwner(resource.data.professionalId);
      allow list: if signedIn() && resource.data.professionalId == request.auth.uid;
      allow create: if validNewBooking(request.resource.data);
      allow update: if isOwner(resource.data.professionalId)
        && request.resource.data.professionalId == resource.data.professionalId
        && request.resource.data.diff(resource.data).affectedKeys()
             .hasOnly(['status','expiresAt','confirmedAt','customerId','updatedAt','customerName','customerPhone'])
        // anonimização a pedido da cliente (LGPD): só aceita os valores neutros
        && (!request.resource.data.diff(resource.data).affectedKeys().hasAny(['customerName','customerPhone'])
            || (request.resource.data.customerName == 'Cliente removida' && request.resource.data.customerPhone == '0000000000'))
        && request.resource.data.status in ['pending','confirmed','rejected','cancelled','completed','expired'];
      allow delete: if isOwner(resource.data.professionalId); // exclusão da conta (LGPD)
    }

    // ---------- bookingStatus: consulta pública do status via código secreto ----------
    // Contém apenas o necessário (sem nome nem telefone). O id é aleatório e só
    // quem recebeu o link da solicitação o conhece. Listagem é proibida.
    match /bookingStatus/{token} {
      allow get: if true;
      allow list: if false;
      allow create: if request.resource.data.keys().hasOnly(['professionalId','bookingId','status','date',
            'startMin','durationMin','serviceName','expiresAt'])
        && request.resource.data.status == 'pending'
        && getAfter(/databases/$(database)/documents/bookings/$(request.resource.data.bookingId)).data.statusToken == token
        && getAfter(/databases/$(database)/documents/bookings/$(request.resource.data.bookingId)).data.professionalId
             == request.resource.data.professionalId;
      allow update: if isOwner(resource.data.professionalId)
        && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['status','updatedAt']);
      allow delete: if isOwner(resource.data.professionalId); // exclusão da conta (LGPD)
    }

    // ---------- customers: privado da profissional ----------
    match /customers/{id} {
      // get por id: o id começa com o uid, então funciona também para documento ainda inexistente (transação)
      allow get: if signedIn() && id.matches('^' + request.auth.uid + '_[0-9]{10,15}$');
      allow list: if signedIn() && resource.data.professionalId == request.auth.uid;
      allow create: if signedIn()
        && request.resource.data.professionalId == request.auth.uid
        && id.matches('^' + request.auth.uid + '_[0-9]{10,15}$')
        && request.resource.data.keys().hasOnly(['professionalId','name','phone','firstBookingDate','createdAt']);
      allow update: if isOwner(resource.data.professionalId)
        && request.resource.data.professionalId == resource.data.professionalId;
      allow delete: if isOwner(resource.data.professionalId); // exclusão de dados da cliente / da conta (LGPD)
    }

    // ---------- blockedSlots: privado da profissional ----------
    match /blockedSlots/{id} {
      allow read: if signedIn() && resource.data.professionalId == request.auth.uid;
      allow create: if isOwner(request.resource.data.professionalId);
      allow delete: if isOwner(resource.data.professionalId);
      allow update: if false;
    }

    match /{document=**} { allow read, write: if false; }
  }
}
```

### Por que existem coleções além das 6 pedidas?
- **`slugs`** — garante que o identificador público seja único (transação) e permite achar a profissional sem listar todas.
- **`slotLocks`** — travas de 15 min por horário. É o mecanismo que impede reservas sobrepostas e permite à página pública saber o que está ocupado **sem ler `bookings`** (que contém nome e telefone).
- **`bookingStatus`** — espelho sem dados pessoais, lido pelo código secreto do link de acompanhamento.

---

## 3. Publicar na Vercel (ou GitHub Pages)

**Vercel (sem build):**
1. Crie um repositório no GitHub com `index.html`, `firebase-config.js`, `firestore.rules`, `manifest.webmanifest`, `sw.js`, `vercel.json`, `favicon.ico` e a pasta `icons/` na raiz.
2. Em https://vercel.com → **Add New → Project** → importe o repositório.
3. *Framework Preset*: **Other**. Deixe *Build Command* e *Output Directory* vazios → **Deploy**.
4. Adicione o domínio gerado (`seu-projeto.vercel.app`) em **Firebase → Authentication → Domínios autorizados**.
5. O link público de cada profissional é `https://seu-projeto.vercel.app/?p=identificador`.

Alternativa: arrastar a pasta para https://vercel.com/new (deploy direto) ou usar GitHub Pages (Settings → Pages → branch `main`, pasta `/root`).

---

## 3.1 Instalar como app (PWA)

A Nali é um PWA instalável (somente o **painel da profissional**; as páginas públicas das clientes `?p=...` não oferecem instalação).

- **Android (Chrome):** no painel, toque em **Instalar** (banner no Início ou card em Configurações) ou menu (⋮) › **Instalar app**.
- **iPhone/iPad (Safari):** toque em **Compartilhar** › **Adicionar à Tela de Início**. O botão Instalar mostra esse passo a passo.
- Requer HTTPS (a Vercel já fornece).
- Arquivos: `manifest.webmanifest`, `sw.js`, `icons/`, `favicon.ico` e `vercel.json` (cabeçalhos de cache do service worker). Suba todos junto com o `index.html`.
- O service worker guarda o app e o SDK do Firebase para abrir rápido e funcionar sem conexão. **Agendar e consultar dados continua exigindo internet**; Firestore e Auth nunca passam pelo cache.
- Ao publicar nova versão, quem está com o app aberto vê "Nova versão disponível". Para forçar a limpeza do cache, aumente `VERSION` em `sw.js`.

---

## 4. Como a concorrência é tratada

- Cada reserva ocupa documentos `slotLocks` de 15 min com **id determinístico**. Criar uma trava já existente é negado pelas regras e, como a solicitação é gravada em **lote atômico** (booking + status + travas), **nenhum dos documentos é gravado** se um horário já estiver ocupado.
- Solicitações pendentes seguram o horário até o prazo (`expiresAt`). Depois disso a trava pode ser reutilizada por outra solicitação (regra de `update`) e o painel da profissional marca a solicitação como `expired`.
- **Aceitar** usa `runTransaction`: relê o booking e todas as travas, recusa se alguma pertence a outra reserva/bloqueio ainda válido, e só então confirma. Bloqueios manuais também usam travas.
- Cancelar/recusar/expirar liberam as travas em transação.

---

## 5. Limitações conhecidas (leia antes de apresentar)

Sem servidor próprio (Cloud Functions), há limites que **não podem ser eliminados só com o cliente + regras**:

1. **Cliente hostil e travas intermediárias.** As regras exigem as travas do **primeiro e do último** intervalo de cada solicitação, mas não conseguem iterar sobre todas as intermediárias. Um cliente adulterado poderia omitir travas do meio de uma reserva longa. Mitigações: duração limitada a 180 min, conferência na hora de **aceitar** (a profissional vê e confirma manualmente cada reserva) e verificação extra contra confirmadas já existentes. A proteção completa exige Cloud Function (plano Blaze) que crie as travas no servidor.
2. **Expiração é "preguiçosa".** Não há tarefa agendada no servidor: a expiração é aplicada (a) pelas regras/lógica ao reaproveitar a trava e (b) pelo painel da profissional quando aberto (a cada minuto). Para o cliente, o status `expired` é calculado pela data de expiração, mesmo que o painel esteja fechado.
3. **Antecedência mínima e horário de funcionamento** são validados no navegador e na aceitação manual, mas as regras não os verificam (exigiria muitas leituras por requisição). Uma solicitação adulterada seria apenas uma solicitação pendente que a profissional pode recusar.
4. **Spam/abuso.** Qualquer pessoa pode enviar solicitações (é o requisito de "sem login"). Ative **App Check** e, se necessário, limite via Cloud Functions. As regras limitam formato e tamanho dos campos.
5. **Link de acompanhamento = segredo.** Quem tiver o link vê o status e dados mínimos (serviço, data, hora). Nome e telefone nunca são expostos publicamente.
6. **Fuso horário.** Os horários são "de relógio de parede" no fuso salvo no cadastro da profissional (fuso do navegador dela); a página pública usa esse mesmo fuso.
7. **Telefone da profissional** fica no documento público `professionals` (é o contato do negócio). Não é exibido na página pública atual, mas é legível via Firestore.
8. Sem notificações push/e-mail à profissional nesta versão: ela precisa abrir o painel (que atualiza em tempo real) para ver novas solicitações.

---

## 6. Lista de testes necessários

**Autenticação**
- [ ] Cadastro com e-mail novo; e-mail repetido mostra erro claro.
- [ ] Login com senha errada mostra erro; login correto entra.
- [ ] Recuperação de senha envia e-mail.
- [ ] Recarregar a página mantém a sessão; sair e tentar abrir o painel exige login.
- [ ] Conta nova cai no onboarding; conta concluída vai direto ao Início.

**Onboarding**
- [ ] Fechar a aba na etapa 2 ou 3 e voltar retoma da etapa salva.
- [ ] Não avança na etapa 2 sem serviço; valida duração (múltiplo de 15) e preço.
- [ ] Etapa 3 recusa fim antes do início e nenhum dia marcado.
- [ ] Identificador já usado por outra conta é recusado; o próprio funciona.

**Página pública (aba anônima, celular)**
- [ ] `?p=identificador` abre sem login; identificador inexistente mostra "não encontrada".
- [ ] Dias fechados/folgas ficam desabilitados; horários respeitam duração, pausa e antecedência mínima.
- [ ] Enviar solicitação gera link de status; status mostra "Pendente".
- [ ] Horário solicitado some para outras clientes imediatamente.
- [ ] **Concorrência:** duas abas anônimas escolhem o mesmo horário e enviam ao mesmo tempo → apenas uma é aceita, a outra recebe aviso.
- [ ] Offline: enviar mostra erro e nada é salvo.

**Painel**
- [ ] Nova solicitação aparece em tempo real em Solicitações e no Início (contador).
- [ ] Aceitar → status "Confirmado" para a cliente; cliente aparece em Clientes.
- [ ] Recusar/cancelar → horário volta a ficar disponível na página pública.
- [ ] Concluir → contador "concluídos no mês" sobe.
- [ ] Solicitação além do prazo vira "Expirada" e libera o horário.
- [ ] Bloquear horário na agenda → some da página pública; liberar → volta. Bloqueio sobre reserva existente é recusado.
- [ ] Agenda: visões dia/semana/mês, navegação, clique abre detalhes.
- [ ] Alterar horários/pausas/folgas/antecedência/prazo em Configurações reflete na página pública.
- [ ] Alterar identificador em Meu espaço: link novo funciona, antigo deixa de funcionar.
- [ ] Copiar link funciona; prévia exibe os dados atuais.

**Segurança (Firebase Rules Playground ou duas contas)**
- [ ] Conta B não lê `bookings`, `customers` nem `blockedSlots` da conta A.
- [ ] Conta B não consegue editar `services`/`professionals`/`availability` da conta A.
- [ ] Usuário anônimo não consegue ler `bookings` nem listar `bookingStatus`.
- [ ] Usuário anônimo não consegue criar booking com status diferente de `pending` nem alterar preço/nome do serviço.
- [ ] Criar trava duplicada (não expirada) é negado.

**Layout**
- [ ] Desktop: barra lateral. Mobile (<900px): menu inferior com "Mais".
- [ ] Sem rolagem horizontal em 360px; foco por teclado visível; Esc fecha modais.
