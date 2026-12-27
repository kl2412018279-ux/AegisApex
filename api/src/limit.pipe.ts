// api/src/limit.pipe.ts
import { BadRequestException, PipeTransform } from '@nestjs/common';

/** Accepts 1..max for ?limit=, so a client can't ask for the whole table. */
export class LimitPipe implements PipeTransform<number, number> {
  constructor(private readonly max: number) {}

  transform(value: number): number {
    if (value < 1 || value > this.max) throw new BadRequestException(`limit must be between 1 and ${this.max}`);
    return value;
  }
}
