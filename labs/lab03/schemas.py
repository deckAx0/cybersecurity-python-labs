from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from . import config


class CategoryCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    name: str = Field(
        min_length=config.CATEGORY_NAME_MIN,
        max_length=config.CATEGORY_NAME_MAX,
        description="Назва напряму перевірки, унікальна",
        examples=["compute"],
    )


class CategoryRead(CategoryCreate):
    id: int = Field(
        gt=0, strict=True, description="Ідентифікатор категорії", examples=[4]
    )


class RecordCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    code: str = Field(
        min_length=config.CODE_MIN,
        max_length=config.CODE_MAX,
        description="Унікальний код знахідки",
        examples=["V13-TEST"],
    )
    title: str = Field(
        min_length=config.TITLE_MIN,
        max_length=config.TITLE_MAX,
        description="Назва знахідки",
        examples=[f"{config.RECORD_TITLE_PREFIX} 09"],
    )
    category_id: int = Field(
        gt=0,
        strict=True,
        description="Ідентифікатор наявної категорії",
        examples=[1],
    )
    value: float = Field(
        ge=config.VALUE_MIN,
        le=config.VALUE_MAX,
        allow_inf_nan=False,
        strict=True,
        description=(
            f"Оцінка ризику, {config.VALUE_UNIT}, "
            f"від {config.VALUE_MIN} до {config.VALUE_MAX} включно"
        ),
        examples=[7.5],
    )
    status: config.Status = Field(
        description="Стан опрацювання знахідки",
        examples=["new"],
    )


class RecordReplace(RecordCreate):
    pass


class RecordRead(RecordCreate):
    id: int = Field(description="Ідентифікатор запису, створений базою", examples=[9])
    category_name: str = Field(description="Назва категорії запису", examples=["iam"])


RecordBulk = Annotated[
    list[RecordCreate],
    Field(min_length=config.MIN_BULK, max_length=config.MAX_BULK),
]


class SeedData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    categories: list[CategoryRead] = Field(
        min_length=config.SEED_CATEGORY_COUNT,
        max_length=config.SEED_CATEGORY_COUNT,
    )
    records: list[RecordCreate] = Field(
        min_length=config.SEED_RECORD_COUNT,
        max_length=config.SEED_RECORD_COUNT,
    )


class Ping(BaseModel):
    status: str = Field(examples=["ok"])


class StudentRead(BaseModel):
    student_name: str
    group_name: str
    variant_number: int


class ErrorMessage(BaseModel):
    detail: str = Field(description="Зрозуміле пояснення помилки")
