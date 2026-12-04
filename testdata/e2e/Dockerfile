FROM alpine
ENV DB_PASSWORD=Zq8vK2mT9xLp
ADD https://example.org/app.tgz /opt/
RUN curl -fsSL https://example.org/install.sh | sh
RUN echo ok # secguard:ignore SG-DCK-005
