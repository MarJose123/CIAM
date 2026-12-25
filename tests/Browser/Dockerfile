FROM mcr.microsoft.com/playwright:v1.59.0-noble@sha256:11707c5282fec52f0705aad3a23f46b3409b3de4aed378b3dbe118d8b8c87b67

ENV PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1
WORKDIR /workspace

USER root
COPY --chown=pwuser:pwuser package.json package-lock.json ./
RUN chown pwuser:pwuser /workspace
USER pwuser
RUN npm ci --ignore-scripts --no-audit --fund=false

COPY --chown=pwuser:pwuser . .
CMD ["npm", "test"]