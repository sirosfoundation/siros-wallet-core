// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import type { ReviewChoice, ReviewImage, ReviewItem, ReviewScreen, ReviewSlot, ReviewText } from './engine_adapter_wasm.js';

export function reviewText(value: ReviewText): string;
export function reviewLabel(value: ReviewText): string;
export function imageSource(image?: ReviewImage): string | undefined;
export function registrationFinding(item: ReviewItem):
  'unregistered' | 'not_evaluated' | 'over_request' | 'intended_use_mismatch' | undefined;

export interface PresentationReview {
  readonly plan?: number;
  readonly slots: { slot: ReviewSlot; index: number; picks: number[] }[];
  readonly actions: ReviewScreen['ui_labels'];
  readonly transactions: NonNullable<ReviewSlot['transaction']>[];
  readonly confirming: boolean;
  readonly ready: boolean;
  readonly complete: boolean;
  readonly missingAuthentication: boolean;
  /** Return this only after the user approves the final disclosure. */
  readonly choice?: ReviewChoice;
  selectPlan(index: number): PresentationReview;
  /** Toggle one option, replacing the previous choice for a single-select slot. */
  select(slot: number, option: number): PresentationReview;
  /** Complete the transaction step. Changing its credential resets confirmation. */
  confirm(): PresentationReview;
  back(): PresentationReview;
  /** Report load or failure of an image shown in a disclosure. */
  image(value: ReviewImage, loaded: boolean): PresentationReview;
}

/** Start fresh for each review callback. Each interaction returns the next view. */
export function beginReview(screen: ReviewScreen, strongAuthentication?: boolean, channel?: 'link' | 'dc_api'): PresentationReview;
