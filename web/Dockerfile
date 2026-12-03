FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json tsconfig.json index.html ./
COPY src src
RUN npm ci --no-audit --no-fund && npm run build
FROM nginx:alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
