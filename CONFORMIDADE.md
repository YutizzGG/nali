# Nali — conformidade (LGPD, acessibilidade e itens legais)

> Material técnico de apoio, **não é parecer jurídico**. Antes de publicar, peça a revisão de um(a) advogado(a) e confira os dados em `privacidade.html` e `termos.html`.

## O que a Nali é (e por que isso define o que se aplica)
SaaS de agendamento: a **profissional** cria conta; a **cliente** pede horário informando só **nome e telefone**. Não há pagamentos, depoimentos, anúncios, análise de visitas nem imagens de terceiros no app.
Papéis na LGPD: Nali = controladora dos dados da profissional e **operadora** dos dados das clientes; a profissional = controladora dos dados das clientes.

## Decisão item a item
| Pedido | Entrou? | Como / por quê |
|---|---|---|
| Política de privacidade | **Sim** | `privacidade.html` — dados, bases legais, integrações, retenção, direitos, transferência internacional |
| Termos de uso | **Sim** | `termos.html` — inclui deveres da profissional como controladora dos dados da cliente |
| Aviso de consentimento de cookies | **Não (faixa)** | Só há armazenamento estritamente necessário (login, cache, lista de solicitações). Uma faixa pedindo consentimento para nada seria enganosa. O assunto está explicado na seção 3 da política. **Se adicionar analytics/pixel, aí sim é preciso faixa com consentimento prévio.** |
| Política de reembolso | **PENDENTE** | Com as assinaturas por chave (pagamento via PIX fora do app) a Nali passa a cobrar das profissionais. Defina e publique, antes de vender, as regras de cancelamento/reembolso e a validade (30 dias a partir da ativação) nos Termos (CDC e Decreto 7.962/2013). A política de privacidade já cita os dados da assinatura. |
| Revisar formulários (LGPD) | **Sim** | Cadastro: nome, e-mail, senha + aceite registrado (data e versão). Cliente: só nome e telefone, com aviso de finalidade e link da política. Nenhum campo desnecessário (sem CPF, e-mail ou endereço da cliente). |
| Exclusão dos próprios dados | **Sim** | Configurações › *Excluir minha conta e dados* (pede senha) e *Baixar meus dados*; em Clientes › *Excluir dados desta cliente* (anonimiza histórico). A cliente pede à profissional (contato na página de status). |
| Ferramenta de análise / rastreadores | **Revisado: não existem** | Nenhum Google Analytics, pixel ou similar. `measurementId` do Firebase não está configurado. |
| Integrações externas | **Revisado** | Firebase Auth/Firestore, SDK via gstatic, Google Fonts, Vercel. Listadas na política. **Recomendação:** hospedar Inter e Outfit no próprio site (as duas são licença OFL) para não enviar o IP da visitante ao Google; depois remova as linhas do Google Fonts. |
| Acessibilidade | **Sim** | Ver abaixo |
| Depoimentos falsos / promessas sem prova | **Revisado: não há** | Nenhum depoimento, nota ou promessa de resultado no app. Mantenha assim; ao publicar depoimentos, use só reais e com autorização. |
| Direitos autorais das imagens | **Revisado** | Só ícones/logo próprios e a foto que a própria profissional envia (Termos exigem que ela tenha o direito). Fontes Inter/Outfit: licença OFL. |
| Dados legais | **Ajustado** | A Nali é mantida por pessoa física (sem CNPJ). Dados preenchidos: Pedro Silva, São Gonçalo/RJ e blankstudio.contato@gmail.com. Banco em nam5 (EUA), já informado como transferência internacional. |

## Acessibilidade (LBI art. 63, WCAG 2.1 AA)
- Contraste: texto cinza `#85707A → #6B5660` (4,4 → 5,4:1), verde de status ajustado, bordas de campos/dias/horários `#A88995` (≥ 3:1), card cancelado sem transparência.
- Teclado: link "Ir para o conteúdo", foco preso e devolvido no diálogo (Esc fecha), Enter/Espaço em elementos com `role="button"`.
- Leitores de tela: diálogo com `role`/`aria-labelledby` só quando aberto; removida a região `aria-live` que anunciava a tela inteira; checkboxes com rótulo.
- Imagens: foto de perfil e ícones decorativos com `alt=""` (o nome do espaço já está no texto ao lado).
- Pendente recomendado: teste com leitor de tela real (NVDA/VoiceOver) e declaração de acessibilidade se desejar.

## Leis brasileiras relevantes
LGPD (Lei 13.709/2018) · Marco Civil da Internet (Lei 12.965/2014, guarda de logs) · CDC (Lei 8.078/1990) e Decreto 7.962/2013 (se houver venda online) · Lei Brasileira de Inclusão (Lei 13.146/2015, art. 63) · Lei de Direitos Autorais (Lei 9.610/1998). Agentes de pequeno porte têm tratamento simplificado (Res. CD/ANPD nº 2/2022), mas o canal do titular continua obrigatório.

## Ao publicar
1. Publique `firestore.rules` de novo (houve mudanças: exclusão pelo dono, anonimização, campos de aceite).
2. Faça o deploy e preencha os campos amarelos.
3. Contas já existentes não têm registro de aceite; considere pedir novo aceite no próximo login.
