# NALI — Guia de configuração, regras de segurança, publicação e testes

Sistema de agendamento para nail designers em **um único arquivo de aplicação** (`index.html`, mais o `firebase-config.js` só com as credenciais), com Firebase Authentication e Cloud Firestore (plano gratuito Spark).

---

## 1. Configurar o Firebase

1. Acesse https://console.firebase.google.com e crie um projeto (pode desativar o Google Analytics).
2. **Authentication → Começar → Método de login → ative E-mail/senha, Google e Apple.**
   - **Google:** basta ativar e escolher o e-mail de suporte do projeto.
   - **Apple:** exige conta Apple Developer. Crie um *Services ID*, uma chave *Sign in with Apple* e informe Team ID, Key ID e a chave privada no Firebase. Copie o *callback* que o Firebase mostra (`https://SEU-PROJETO.firebaseapp.com/__/auth/handler`) para o Services ID, junto com o domínio do site.
   - O selo "Último login" da tela de acesso é guardado só no aparelho (localStorage), sem custo e sem dados no servidor.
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

    // ---------- Assinatura (chaves de ativação) ----------
    // Administradora: documento admins/{uid} criado À MÃO no console do Firebase.
    function isAdmin() {
      return signedIn() && exists(/databases/$(database)/documents/admins/$(request.auth.uid));
    }
    // Assinatura vigente: subscriptions/{uid}.baseAt + totalDays dias > agora (relógio do SERVIDOR).
    function subActive(pid) {
      let p = /databases/$(database)/documents/subscriptions/$(pid);
      return exists(p) && get(p).data.baseAt + duration.value(get(p).data.totalDays, 'd') > request.time;
    }
    // Configurações iniciais (serviços, horários) ficam liberadas durante o onboarding;
    // depois que ele termina, só com assinatura vigente.
    function setupOpen(pid) {
      let pp = /databases/$(database)/documents/professionals/$(pid);
      return subActive(pid) || !exists(pp) || get(pp).data.get('onboardingDone', false) != true;
    }
    function keyPath(h) { return /databases/$(database)/documents/licenseKeys/$(h); }

    // Resgate: a gravação da assinatura só passa se, NO MESMO LOTE, uma chave "available"
    // for marcada como usada por esta conta. Duas contas na mesma chave => a segunda falha.
    //  - assinatura vigente: soma os dias da chave ao total (renovação antecipada);
    //  - sem assinatura ou vencida: recomeça em "agora" (request.time) com os dias da chave.
    function validRedeem(uid, d) {
      let kp = keyPath(d.lastKeyHash);
      return d.keys().hasOnly(['baseAt','totalDays','lastKeyHash','updatedAt'])
        && d.lastKeyHash is string && d.lastKeyHash.size() == 64
        && d.totalDays is int && d.totalDays >= 1 && d.totalDays <= 3660
        && d.updatedAt == request.time
        && get(kp).data.status == 'available'
        && getAfter(kp).data.status == 'used'
        && getAfter(kp).data.usedBy == uid
        && getAfter(kp).data.usedAt == request.time
        && (
          ( resource != null
            && resource.data.baseAt + duration.value(resource.data.totalDays, 'd') > request.time
            && d.baseAt == resource.data.baseAt
            && d.totalDays == resource.data.totalDays + get(kp).data.durationDays )
          ||
          ( !(resource != null
              && resource.data.baseAt + duration.value(resource.data.totalDays, 'd') > request.time)
            && d.baseAt == request.time
            && d.totalDays == get(kp).data.durationDays )
        );
    }

    // admins: a própria pessoa só consegue confirmar que é admin; ninguém escreve por aqui.
    match /admins/{uid} {
      allow get: if isOwner(uid);
      allow list, write: if false;
    }

    // licenseKeys: id = SHA-256 da chave (a chave em si nunca é guardada).
    match /licenseKeys/{h} {
      allow get: if signedIn();   // só quem conhece a chave consegue montar o id
      allow list: if isAdmin();
      allow create: if isAdmin()
        && request.resource.data.keys().hasOnly(['status','durationDays','label','createdAt','createdBy'])
        && request.resource.data.status == 'available'
        && request.resource.data.durationDays is int
        && request.resource.data.durationDays >= 1 && request.resource.data.durationDays <= 366;
      allow update: if isAdmin()
        || ( signedIn()
             && resource.data.status == 'available'
             && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['status','usedBy','usedByEmail','usedAt'])
             && request.resource.data.status == 'used'
             && request.resource.data.usedBy == request.auth.uid
             && request.resource.data.usedByEmail is string
             && request.resource.data.usedByEmail.lower() == request.auth.token.email.lower()
             && request.resource.data.usedAt == request.time
             && getAfter(/databases/$(database)/documents/subscriptions/$(request.auth.uid)).data.lastKeyHash == h );
      allow delete: if isAdmin();
    }

    // subscriptions: leitura pública (a página pública precisa saber se a agenda está ativa;
    // só tem datas e o hash da última chave).
    match /subscriptions/{uid} {
      allow get: if true;
      allow list: if isAdmin();
      allow create, update: if isAdmin() || (isOwner(uid) && validRedeem(uid, request.resource.data));
      allow delete: if isAdmin();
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
    // Dados do perfil continuam editáveis mesmo com a assinatura vencida.
    match /professionals/{uid} {
      allow get: if true;
      allow list: if isAdmin();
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
        // onboarding concluído não pode ser "desfeito" (evitaria o bloqueio por assinatura)
        && (resource == null || resource.data.get('onboardingDone', false) != true
            || request.resource.data.get('onboardingDone', false) == true)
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
      allow create: if isOwner(request.resource.data.professionalId) && validService(request.resource.data)
        && setupOpen(request.resource.data.professionalId);
      allow update: if isOwner(resource.data.professionalId)
        && request.resource.data.professionalId == resource.data.professionalId
        && validService(request.resource.data)
        && setupOpen(resource.data.professionalId);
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
        && request.resource.data.pendingExpiryHours >= 1 && request.resource.data.pendingExpiryHours <= 168
        && setupOpen(uid);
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
      allow create: if (signedIn() && isOwner(request.resource.data.professionalId)
                        && subActive(request.resource.data.professionalId))
        || lockPublicOk(lockId, request.resource.data);
      // reaproveitar uma trava de solicitação pendente já expirada
      allow update: if (isOwner(resource.data.professionalId)
          && request.resource.data.professionalId == resource.data.professionalId
          && subActive(resource.data.professionalId))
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
        // agenda desativada (assinatura vencida ou inexistente) não recebe solicitações
        && subActive(d.professionalId)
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
        // assinatura vencida: só a anonimização a pedido da cliente (LGPD) continua permitida
        && (subActive(resource.data.professionalId)
            || (request.resource.data.diff(resource.data).affectedKeys().hasOnly(['customerName','customerPhone','updatedAt'])
                && request.resource.data.diff(resource.data).affectedKeys().hasAny(['customerName','customerPhone'])))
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
        && subActive(resource.data.professionalId)
        && request.resource.data.diff(resource.data).affectedKeys().hasOnly(['status','updatedAt']);
      allow delete: if isOwner(resource.data.professionalId); // exclusão da conta (LGPD)
    }

    // ---------- customers: privado da profissional ----------
    match /customers/{id} {
      // get por id: o id começa com o uid, então funciona também para documento ainda inexistente (transação)
      allow get: if signedIn() && id.matches('^' + request.auth.uid + '_[0-9]{10,15}$');
      allow list: if signedIn() && resource.data.professionalId == request.auth.uid;
      allow create: if signedIn()
        && subActive(request.auth.uid)
        && request.resource.data.professionalId == request.auth.uid
        && id.matches('^' + request.auth.uid + '_[0-9]{10,15}$')
        && request.resource.data.keys().hasOnly(['professionalId','name','phone','firstBookingDate','createdAt']);
      allow update: if isOwner(resource.data.professionalId)
        && subActive(resource.data.professionalId)
        && request.resource.data.professionalId == resource.data.professionalId;
      allow delete: if isOwner(resource.data.professionalId); // exclusão de dados da cliente / da conta (LGPD)
    }

    // ---------- blockedSlots: privado da profissional ----------
    match /blockedSlots/{id} {
      allow read: if signedIn() && resource.data.professionalId == request.auth.uid;
      allow create: if isOwner(request.resource.data.professionalId)
        && subActive(request.resource.data.professionalId);
      allow delete: if isOwner(resource.data.professionalId);
      allow update: if false;
    }

    match /{document=**} { allow read, write: if false; }
  }
}
```

### Coleções de assinatura (chaves de ativação)
- **`licenseKeys`** — uma chave por documento; o id é o SHA-256 da chave (a chave em si nunca é guardada).
- **`subscriptions`** — uma por profissional (`baseAt` + `totalDays` = vencimento).
- **`admins`** — quem é administradora (criado à mão no console).
Veja a seção 2.1.

### Por que existem coleções além das 6 pedidas?
- **`slugs`** — garante que o identificador público seja único (transação) e permite achar a profissional sem listar todas.
- **`slotLocks`** — travas de 15 min por horário. É o mecanismo que impede reservas sobrepostas e permite à página pública saber o que está ocupado **sem ler `bookings`** (que contém nome e telefone).
- **`bookingStatus`** — espelho sem dados pessoais, lido pelo código secreto do link de acompanhamento.

---

## 2.1 Assinaturas por chave de ativação (pagamento manual via PIX)

**Fluxo:** a profissional te chama (WhatsApp/e-mail) → paga o PIX direto para você → você abre `admin.html`, gera uma chave e envia a ela → ela digita a chave no cadastro (campo opcional) ou em **Assinatura** no painel.

**Regras de negócio implementadas**
- Chave única, de uso único, vinculada a **uma** conta: o resgate é uma transação que marca a chave como `used` e grava a assinatura **no mesmo lote**; as regras do Firestore só aceitam as duas gravações juntas e só se a chave estava `available`. Duas contas na mesma chave: a segunda é recusada.
- Validade: **30 dias contados da ativação**, pelo relógio do **servidor** (mudar a hora do celular não adianta). O vencimento é `baseAt + totalDays`.
- Renovação antecipada: se a assinatura ainda está vigente, os dias da nova chave **são somados** ao vencimento. Se venceu (ou nunca existiu), a contagem recomeça na ativação.
- Assinatura vencida ou inexistente → **somente leitura**: a profissional consulta agenda, clientes e histórico, mas não aceita/recusa/cancela, não bloqueia horários, não edita serviços/horários, e a página pública mostra "Agenda indisponível" (e as regras recusam novas solicitações). **Nada é apagado.** Continuam permitidos: editar dados do perfil, baixar os dados, excluir a conta (LGPD) e anonimizar dados de uma cliente.
- Durante o onboarding (antes de concluir a etapa 4) ela pode cadastrar serviços e horários mesmo sem chave. Depois de concluído, só com assinatura vigente.
- Chave: 16 caracteres de um alfabeto de 32 símbolos (sem 0/O/1/I), gerados com `crypto.getRandomValues` (80 bits), no formato `NALI-XXXX-XXXX-XXXX-XXXX`. Só o hash fica no banco, então **a chave aparece uma única vez** na tela de geração. Perdeu? Invalide e gere outra.

**Configurar o painel administrativo (uma vez)**
1. Publique as regras novas (seção 2) e faça o deploy (inclui `admin.html`).
2. Abra `https://SEU-DOMINIO/admin.html` e entre com o e-mail/senha da **sua conta Nali** (crie uma conta normal no app antes, se ainda não tiver).
3. A tela mostrará "Sem permissão" e o seu **UID**. No Console do Firebase › Firestore, crie a coleção **`admins`** com um documento cujo **ID é esse UID** (um campo qualquer, ex.: `ativo = true`).
4. Recarregue `admin.html`. Ative a verificação em duas etapas na conta Google/e-mail usada nesse login.

**O que o painel faz:** gerar chaves (1 a 50, validade configurável, com anotação de quem pagou e mensagem pronta para copiar); listar/filtrar/buscar chaves por status; invalidar (se a chave já foi usada, os dias dela são descontados da assinatura); ver assinantes vigentes, vencendo (≤ 7 dias), vencidas e sem assinatura; adicionar dias manualmente ou encerrar uma assinatura.

**Contas que já existem:** sem `subscriptions` ficam em modo somente leitura. Para dar cortesia, use **+ dias** no painel.

**Limitações conhecidas**
- Sem Cloud Functions, o resgate e o bloqueio dependem só das regras do Firestore. Teste-as no Rules Playground/emulador antes de abrir ao público (lista na seção 6).
- O e-mail do assinante só aparece no painel depois da 1ª chave resgatada (vem do registro da chave). Antes disso, use nome/telefone.
- O registro da chave (hash, e-mail, datas) permanece após a exclusão da conta; isso consta na política de privacidade.
- "1 mês" = 30 dias (as regras não calculam meses de calendário).
- As regras fazem leituras extras (assinatura) em cada gravação. O limite do Firestore é 20 consultas a outros documentos por lote; confira no teste de concorrência com um serviço de 180 min.
- Se a assinatura vencer com solicitações pendentes, elas não podem ser aceitas/recusadas até renovar (a profissional ainda vê os dados e a cliente vê o status).
- Antes de vender: defina regras de cancelamento/reembolso nos Termos (ver CONFORMIDADE.md).

---

## 3. Publicar na Vercel (ou GitHub Pages)

**Vercel (sem build):**
1. Crie um repositório no GitHub com `index.html`, `admin.html`, `firebase-config.js`, `firestore.rules`, `manifest.webmanifest`, `sw.js`, `vercel.json`, `favicon.ico` e a pasta `icons/` na raiz.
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

**Assinatura (Rules Playground ou duas contas)**
- [ ] Conta nova sem chave: conclui o onboarding, entra no painel em modo somente leitura com banner "Ative sua assinatura"; aceitar/recusar, bloquear horário e editar serviços abrem a tela de ativação.
- [ ] Página pública de uma profissional sem assinatura mostra "Agenda indisponível"; criar `bookings` (aba anônima / Playground) é negado.
- [ ] Gerar chave no admin → ativar na conta A: assinatura criada, vencimento = ativação + 30 dias; a chave aparece como "Usada".
- [ ] Mesma chave na conta B (inclusive em duas abas ao mesmo tempo): só uma consegue; a outra recebe "já foi utilizada".
- [ ] Chave inexistente, mal digitada ou invalidada: mensagem clara, nada é gravado.
- [ ] Renovação antecipada: ativar 2ª chave com assinatura vigente soma 30 dias ao vencimento atual (não reinicia).
- [ ] Vencida (no admin: "Encerrar"): painel somente leitura, dados intactos, página pública pausada; ativar nova chave libera tudo de novo, sem perder nada.
- [ ] Segurança: usuária comum **não** consegue gravar `subscriptions` sem consumir chave no mesmo lote, nem escolher o `baseAt`/`totalDays`; não lista `licenseKeys`/`subscriptions`/`professionals`; não escreve em `admins`; não desfaz `onboardingDone`.
- [ ] Conta sem documento em `admins` abre `admin.html` e vê "Sem permissão"; com o documento, vê o painel.
- [ ] Criar reserva pública com um serviço de 180 min (12 travas) funciona (limite de consultas por lote).

**Layout**
- [ ] Desktop: barra lateral. Mobile (<900px): menu inferior com "Mais".
- [ ] Sem rolagem horizontal em 360px; foco por teclado visível; Esc fecha modais.
