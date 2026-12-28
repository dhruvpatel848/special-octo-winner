FROM node:24-alpine AS build
WORKDIR /ui
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginx:stable-alpine
COPY --from=build /ui/dist /usr/share/nginx/html
COPY nginx.conf /etc/nginx/nginx.conf
COPY start-nginx.sh /etc/nginx/start-nginx.sh
RUN sed -i 's/\r$//' /etc/nginx/start-nginx.sh
USER nginx
EXPOSE 8080
ENTRYPOINT ["sh", "/etc/nginx/start-nginx.sh"]
