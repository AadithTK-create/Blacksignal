FROM mongo:8.0

COPY database/init-mongo.js /docker-entrypoint-initdb.d/10-init-mongo.js
