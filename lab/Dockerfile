# Satu image untuk penyerang, bot, dan user normal di lab. Jalan di jaringan docker `labnet`.
FROM kalilinux/kali-rolling
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      nmap hydra nikto sqlmap gobuster dirb apache2-utils curl sshpass openssh-client python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY files/ /lab/
WORKDIR /lab
