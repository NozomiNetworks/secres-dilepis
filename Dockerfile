FROM python:3.15-slim

# Unprivileged user the container runs as (instead of root).
ARG APP_USER=admin
ARG USER_ID=1000
ARG GROUP_ID=1000
ARG APP_DIR=/dilepis

RUN apt-get update && \
    apt-get -y upgrade && \
    apt-get install -y --no-install-recommends rsync openssh-client && \
    rm -rf /var/lib/apt/lists/*

# Create the unprivileged user (home dir needed for ssh keys / known_hosts).
RUN groupadd -g "${GROUP_ID}" "${APP_USER}" && \
    useradd -l -u "${USER_ID}" -g "${GROUP_ID}" -m -s /bin/sh "${APP_USER}"

USER ${APP_USER}
WORKDIR ${APP_DIR}
COPY --chown=${USER_ID}:${GROUP_ID} . .
RUN mkdir -p logs && chmod +x ./entrypoint.sh
ENTRYPOINT ["./entrypoint.sh"]