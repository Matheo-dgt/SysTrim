# Environnement de build & tests reproductible pour SysTrim (Linux / CI / Dev)
# Note : Pour exécuter SysTrim sur Windows ou obtenir directement l'installeur .exe / .msi,
# téléchargez le binaire précompilé dans GitHub Releases (généré par .github/workflows/release.yml).

FROM rust:1.85-bookworm

# Dépendances système Tauri v2 (GTK / WebKit2GTK) + Node.js 22 + pnpm 10
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    ca-certificates \
    build-essential \
    pkg-config \
    libssl-dev \
    libwebkit2gtk-4.1-dev \
    libayatana-appindicator3-dev \
    librsvg2-dev \
    patchelf \
    libxdo-dev \
    && curl -fsSL https://deb.nodesource.com/setup_22.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && npm install -g pnpm@10 \
    && rustup component add clippy rustfmt \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Mise en cache des dépendances frontend
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile

# Copie du projet complet
COPY . .

# Build frontend + vérification Rust par défaut
CMD ["sh", "-c", "pnpm run typecheck && pnpm run build && cd src-tauri && cargo fmt -- --check && cargo clippy --all-targets -- -D warnings && cargo test"]
