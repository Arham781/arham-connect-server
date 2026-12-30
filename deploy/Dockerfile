FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY src/ArhamConnect.Core/ src/ArhamConnect.Core/
COPY src/ArhamConnect.Server/ src/ArhamConnect.Server/
RUN dotnet restore src/ArhamConnect.Server/ArhamConnect.Server.csproj
RUN dotnet publish src/ArhamConnect.Server/ArhamConnect.Server.csproj -c Release -o /app/publish --no-restore

FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app
RUN mkdir -p /app/data /app/wwwroot/downloads
COPY --from=build /app/publish .
ENV ASPNETCORE_ENVIRONMENT=Production
ENV ArhamConnect__RequireHttpsRedirect=false
EXPOSE 8080
# Automatically respects $PORT injected by Render / Railway / Fly.io (defaults to 8080)
ENTRYPOINT ["sh", "-c", "ASPNETCORE_URLS=http://0.0.0.0:${PORT:-8080} exec dotnet ArhamConnect.Server.dll"]
