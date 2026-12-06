from app import app

if __name__ == "__main__":
    import uvicorn
    from app.config import settings

    uvicorn.run("app.main:app", host=settings.api_host, port=settings.api_port, reload=True)
