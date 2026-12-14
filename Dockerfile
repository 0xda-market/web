FROM ruby:3.3.11-slim AS build

WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*
COPY Gemfile Gemfile.lock ./
RUN bundle install
COPY . .
RUN bundle exec rake

FROM ruby:3.3.11-slim

ARG RELEASE_SHA=unknown
ENV RELEASE_SHA=$RELEASE_SHA \
    PORT=1927
WORKDIR /app
COPY --from=build /usr/local/bundle /usr/local/bundle
COPY --from=build /app /app

EXPOSE 1927
CMD ["bin/start"]
