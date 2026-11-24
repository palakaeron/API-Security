from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Organization, Project, User
from app.routers.schemas import (
    ProjectCreate,
    ProjectListResponse,
    ProjectRead,
    ProjectUpdate,
)
from app.security.dependencies import get_current_user

router = APIRouter(prefix="/projects", tags=["projects"])
DbSession = Annotated[Session, Depends(get_db)]
CurrentUser = Annotated[User, Depends(get_current_user)]


def _get_project_owned_by(db: Session, project_id: int, user_id: int) -> Project:
    """Load a project by ID, returning 404 if missing or not owned by user_id."""
    project = db.get(Project, project_id)
    if project is None or project.owner_id != user_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="project not found")
    return project


@router.post("", response_model=ProjectRead, status_code=status.HTTP_201_CREATED)
def create_project(
    payload: ProjectCreate, db: DbSession, current_user: CurrentUser
) -> Project:
    if payload.org_id is not None and db.get(Organization, payload.org_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="organization not found")
    project = Project(name=payload.name, owner_id=current_user.id, org_id=payload.org_id)
    db.add(project)
    db.commit()
    db.refresh(project)
    return project


@router.get("", response_model=ProjectListResponse)
def list_projects(
    db: DbSession,
    current_user: CurrentUser,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> ProjectListResponse:
    condition = Project.owner_id == current_user.id
    total = db.scalar(select(func.count()).select_from(Project).where(condition)) or 0
    items = list(
        db.scalars(
            select(Project).where(condition).order_by(Project.id).offset(offset).limit(limit)
        ).all()
    )
    return ProjectListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get("/{project_id}", response_model=ProjectRead)
def get_project(project_id: int, db: DbSession, current_user: CurrentUser) -> Project:
    return _get_project_owned_by(db, project_id, current_user.id)


@router.patch("/{project_id}", response_model=ProjectRead)
def update_project(
    project_id: int, payload: ProjectUpdate, db: DbSession, current_user: CurrentUser
) -> Project:
    project = _get_project_owned_by(db, project_id, current_user.id)
    changes = payload.model_dump(exclude_unset=True)
    if not changes:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="at least one project field is required",
        )
    if "org_id" in changes and changes["org_id"] is not None:
        if db.get(Organization, changes["org_id"]) is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="organization not found"
            )
    for field, value in changes.items():
        setattr(project, field, value)
    db.commit()
    db.refresh(project)
    return project


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_project(project_id: int, db: DbSession, current_user: CurrentUser) -> None:
    project = _get_project_owned_by(db, project_id, current_user.id)
    db.delete(project)
    db.commit()
