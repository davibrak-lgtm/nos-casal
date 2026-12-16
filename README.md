# Nós · caderno do casal

Site do Davi e da Bárbara: painel, agenda, banco de rolês, caixa do casal, metas, datas e álbum.

- `index.html`: o site inteiro (sem build), publicado pelo GitHub Pages.
- `supabase-schema.sql`: banco de dados no Supabase (projeto `nos-casal`).

## Segurança
- Login por e-mail e senha + confirmação por link/código enviado ao e-mail. Sem ela o banco não entrega nada (RLS exige sessão vinda do e-mail).
- Cada casal só enxerga os próprios dados; fotos em bucket privado, com links temporários.
- No site só vai a chave pública (publishable). Nunca colocar a chave secreta nem a senha do banco aqui.
