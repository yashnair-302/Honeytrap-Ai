# One image for every decoy on Fargate. It contains no decoy, no AWS tools and no
# credentials: the generated files arrive as a bundle when a task starts.
FROM node:24-alpine
WORKDIR /runner
COPY runner.js ./
RUN mkdir /decoy && chown node /decoy
USER node
ENV HOST=0.0.0.0 PORT=8080
EXPOSE 8080
CMD ["node", "runner.js"]
